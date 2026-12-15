package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

const jwksCacheTTL = 60 * time.Second

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

type jwksVerifier struct {
	uri         string
	spireIssuer string
	svidAud     string

	mu      sync.Mutex
	cached  *jwksDoc
	fetched time.Time
	client  *http.Client

	// caPath is the trust bundle backing the client's RootCAs. SPIRE
	// rotates its self-signed root CA (~24h TTL) and spiffe-helper
	// rewrites the bundle in place, so the pool is re-read whenever
	// the file's mtime moves (otherwise TLS to the JWKS endpoint fails
	// verification after the first rotation until the pod restarts).
	caPath    string
	caModTime time.Time
}

// NewJWKSVerifier returns a JWKSVerifier that fetches keys from uri
// (cached for 60s) and verifies SPIRE-issued JWT-SVIDs. When the
// SPIRE_JWKS_CA_FILE environment variable is set, the JWKS endpoint's
// TLS certificate is verified against that CA file (the SPIFFE trust
// bundle, written by spiffe-helper in the OpenShift deployment). The
// sidecar writes the bundle a few seconds after pod start, so the
// read is retried for up to 30s before giving up. The bundle is
// re-read whenever its mtime changes (SPIRE CA rotation).
func NewJWKSVerifier(uri, spireIssuer, svidAudience string) JWKSVerifier {
	client := &http.Client{Timeout: 10 * time.Second}
	caPath := os.Getenv("SPIRE_JWKS_CA_FILE")
	var caModTime time.Time
	if caPath != "" {
		c, err := newCAClient(caPath, 30*time.Second)
		if err != nil {
			log.Fatalf("jwks: SPIRE_JWKS_CA_FILE: %v", err)
		}
		mt, err := caBundleModTime(caPath)
		if err != nil {
			log.Fatalf("jwks: stat SPIRE_JWKS_CA_FILE %s: %v", caPath, err)
		}
		caModTime = mt
		client = c
	}
	return &jwksVerifier{
		uri:         uri,
		spireIssuer: spireIssuer,
		svidAud:     svidAudience,
		client:      client,
		caPath:      caPath,
		caModTime:   caModTime,
	}
}

func caBundleModTime(path string) (time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

// reloadCABundle re-reads the trust bundle when its mtime has moved,
// replacing the client's transport entirely: mutating RootCAs on a
// live transport does not re-verify keep-alive connections already
// authenticated under a removed CA, so the old transport (and its
// idle connections) is closed. Called with v.mu held.
func (v *jwksVerifier) reloadCABundle() {
	if v.caPath == "" {
		return
	}
	mt, err := caBundleModTime(v.caPath)
	if err != nil || !mt.After(v.caModTime) {
		return
	}
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(v.caPath)
	if err != nil || !pool.AppendCertsFromPEM(pemBytes) {
		return
	}
	v.caModTime = mt
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	old := v.client.Transport
	v.client.Transport = transport
	if old, ok := old.(interface{ CloseIdleConnections() }); ok {
		old.CloseIdleConnections()
	}
}

// waitForCABundle reads pemBytes from path into pool, retrying until
// the deadline (the spiffe-helper sidecar may not have written it yet).
// newCAClient returns an HTTP client whose TLS roots are exactly the
// certificates in caPath, waiting up to wait for the file to appear
// (sidecars and projected ConfigMaps can lag pod start).
func newCAClient(caPath string, wait time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !waitForCABundle(caPath, pool, wait) {
		return nil, fmt.Errorf("no certificates readable from %s after %s", caPath, wait)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}, nil
}

func waitForCABundle(path string, pool *x509.CertPool, deadline time.Duration) bool {
	deadlineAt := time.Now().Add(deadline)
	for {
		pemBytes, err := os.ReadFile(path)
		if err == nil && pool.AppendCertsFromPEM(pemBytes) {
			return true
		}
		if time.Now().After(deadlineAt) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (v *jwksVerifier) fetch() (*jwksDoc, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.reloadCABundle()
	if v.cached != nil && time.Since(v.fetched) < jwksCacheTTL {
		return v.cached, nil
	}
	resp, err := v.client.Get(v.uri)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch: HTTP %d", resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("jwks parse: %w", err)
	}
	v.cached, v.fetched = &doc, time.Now()
	return &doc, nil
}

// VerifySVID checks the JWT-SVID signature against the JWKS, then its
// iss/aud/exp claims and the sub prefix (registration check: a validly
// signed SVID from an unregistered identity is still rejected).
func (v *jwksVerifier) VerifySVID(jwt string, subjectPrefix string) (tokens.Claims, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("svid must have three segments")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode svid header: %w", err)
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return nil, fmt.Errorf("parse svid header: %w", err)
	}

	doc, err := v.fetch()
	if err != nil {
		return nil, err
	}
	var key *jwk
	for i := range doc.Keys {
		if doc.Keys[i].Kid == hdr.Kid {
			key = &doc.Keys[i]
			break
		}
	}
	if key == nil {
		return nil, fmt.Errorf("no jwks key for kid %q", hdr.Kid)
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode svid signature: %w", err)
	}

	switch hdr.Alg {
	case "ES256":
		if key.Kty != "EC" || key.Crv != "P-256" {
			return nil, fmt.Errorf("jwks key %q is not EC P-256", hdr.Kid)
		}
		// JWT signatures are IEEE P-1363 (fixed-width r||s), not ASN.1 DER.
		if len(sig) != 64 {
			return nil, fmt.Errorf("ES256 signature must be 64 bytes, got %d", len(sig))
		}
		x, err := b64ToBytes(key.X)
		if err != nil {
			return nil, err
		}
		y, err := b64ToBytes(key.Y)
		if err != nil {
			return nil, err
		}
		point := make([]byte, 0, 1+len(x)+len(y))
		point = append(point, 4)
		point = append(point, x...)
		point = append(point, y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, fmt.Errorf("parse EC public key: %w", err)
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return nil, fmt.Errorf("svid signature validation failed")
		}
	case "RS256":
		if key.Kty != "RSA" {
			return nil, fmt.Errorf("jwks key %q is not RSA", hdr.Kid)
		}
		nBytes, err := b64ToBytes(key.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			return nil, fmt.Errorf("decode rsa exponent: %w", err)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(new(big.Int).SetBytes(eBytes).Int64())}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return nil, fmt.Errorf("svid signature validation failed")
		}
	default:
		return nil, fmt.Errorf("unsupported svid alg %q", hdr.Alg)
	}

	claims, err := tokens.Parse(jwt)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	exp := claims.Int64("exp")
	if exp == 0 {
		return nil, fmt.Errorf("svid has no exp claim")
	}
	if exp <= now {
		return nil, fmt.Errorf("svid expired")
	}
	if nbf := claims.Int64("nbf"); nbf > 0 && nbf > now+30 {
		return nil, fmt.Errorf("svid not active yet")
	}
	if iss := claims.String("iss"); iss != v.spireIssuer {
		return nil, fmt.Errorf("unexpected svid issuer %q", iss)
	}
	if !claims.HasAudience(v.svidAud) {
		return nil, fmt.Errorf("svid audience did not include %q", v.svidAud)
	}
	if sub := claims.String("sub"); !subjectMatches(sub, subjectPrefix) {
		return nil, fmt.Errorf("svid subject %q did not match %q", sub, subjectPrefix)
	}
	return claims, nil
}

func b64ToBytes(b64 string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode jwk coordinate: %w", err)
	}
	return raw, nil
}

// subjectMatches treats an expected value ending in "/" as a path
// prefix and anything else as an exact SPIFFE ID.
func subjectMatches(sub, expected string) bool {
	if strings.HasSuffix(expected, "/") {
		return strings.HasPrefix(sub, expected)
	}
	return sub == expected
}
