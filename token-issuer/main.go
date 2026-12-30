// The token-issuer: mints demo user subject tokens and (in later tasks)
// performs RFC 8693 gateway/supervisor token exchange with SPIFFE JWT-SVID
// client authentication.
package main

import (
	"log/slog"
	"os"
	"time"

	"github.com/redhat-et/zero-trust-agents-v2/internal/config"
	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

// main loads config and the access-token signing key, then serves the
// issuer until the process exits.
func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	usersFile := os.Getenv("USERS_FILE")
	if usersFile == "" {
		usersFile = "config/users.yaml"
	}
	cfg, err := config.Load(usersFile)
	if err != nil {
		logger.Error("load config", "err", err)
		os.Exit(1)
	}
	if cfg.DelegationsFile != "" {
		slog.SetDefault(logger) // one log with one format
	}
	logger.Info("agent audiences loaded", "count", len(cfg.Agents))
	signer, err := tokens.NewSignerFromFile(cfg.SigningKeyFile)
	if err != nil {
		logger.Error("load signing key", "err", err)
		os.Exit(1)
	}
	jwks := NewJWKSVerifier(cfg.JWKSURI, cfg.SPIREIssuer, cfg.SVIDAudience)
	srv := NewServer(cfg, jwks, signer)
	if demoListenerOn(cfg) {
		demoSrv := NewDemoServer(cfg, jwks, signer)
		go func() {
			logger.Info("demo subject-token listener", "addr", demoSrv.Addr)
			if err := demoSrv.ListenAndServe(); err != nil {
				logger.Error("serve demo", "err", err)
				os.Exit(1)
			}
		}()
	}
	logger.Info("token issuer listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil {
		logger.Error("serve", "err", err)
		os.Exit(1)
	}
}

// demoListenerOn: agents without a sandbox don't need the demo endpoint, which
// gives user tokens to everyone. With delegations, it starts only on request.
func demoListenerOn(cfg *config.Config) bool {
	return cfg.DelegationsFile == "" || os.Getenv("DEMO_LISTEN_ADDR") != ""
}

func now() int64 { return time.Now().Unix() }
