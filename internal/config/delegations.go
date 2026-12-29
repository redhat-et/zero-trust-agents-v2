package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// minProxySecret is the shortest client secret that Load accepts.
const minProxySecret = 32

// Delegation says for which user an agent works and what it may do at
// most. The user's own rights still limit it.
type Delegation struct {
	Agent        string   `yaml:"agent"` // SPIFFE ID
	User         string   `yaml:"user"`
	Capabilities []string `yaml:"capabilities"`
}

// LoadDelegations reads the file that "tarvik deploy" writes and returns
// the delegations by the agent's SPIFFE ID.
func LoadDelegations(path string) (map[string]Delegation, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read delegations file: %w", err)
	}
	var file struct {
		Delegations []Delegation `yaml:"delegations"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse delegations file: %w", err)
	}
	if file.Delegations == nil {
		return nil, errors.New("delegations file: no list \"delegations\" (use [] for no agents)")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("delegations file: more than one YAML document")
	}

	byAgent := make(map[string]Delegation, len(file.Delegations))
	for _, d := range file.Delegations {
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("delegations file: agent %q: %w", d.Agent, err)
		}
		if _, ok := byAgent[d.Agent]; ok {
			return nil, fmt.Errorf("delegations file: agent %q is there twice", d.Agent)
		}
		byAgent[d.Agent] = d
	}
	return byAgent, nil
}

func (d Delegation) validate() error {
	switch {
	case !strings.HasPrefix(d.Agent, "spiffe://"):
		return errors.New("not a SPIFFE ID")
	case d.User == "":
		return errors.New("user is required")
	case len(d.Capabilities) == 0:
		return errors.New("capabilities are required")
	}
	for _, c := range d.Capabilities {
		// Spaces separate the scopes in a token.
		if c == "" || strings.ContainsAny(c, " \t\r\n") {
			return fmt.Errorf("capability %q must be one word", c)
		}
	}
	return nil
}

// validateDelegationMode checks the settings for agents without a sandbox.
func (c *Config) validateDelegationMode() error {
	if c.DelegationsFile == "" {
		return nil
	}
	if len(c.ProxyClientSecret) < minProxySecret {
		return fmt.Errorf("PROXY_CLIENT_SECRET needs at least %d characters with DELEGATIONS_FILE", minProxySecret)
	}
	if _, err := LoadUsersStrict(c.UsersFile); err != nil {
		return err
	}
	_, err := LoadDelegations(c.DelegationsFile)
	return err
}

// LoadUsersStrict reads the users by ID. Other than Load without
// delegations, it refuses unknown keys and a file without a list of users, such as a half-written one.
func LoadUsersStrict(path string) (map[string]User, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read users file: %w", err)
	}
	var file usersFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse users file: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("users file: more than one YAML document")
	}
	if file.Users == nil {
		return nil, errors.New("users file: no list \"users\"")
	}
	byID := make(map[string]User, len(file.Users))
	for _, u := range file.Users {
		byID[u.ID] = u
	}
	return byID, nil
}
