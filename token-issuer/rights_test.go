package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/redhat-et/zero-trust-agents-v2/internal/config"
)

const (
	financeRemoved = `delegations:
  - {agent: 'spiffe://lean.example/agent/alice-finance', user: alice, capabilities: [hr]}
`
	aliceLeftFinance = `users:
  - {id: alice, groups: [engineering]}
`
)

// exchange returns the status of a call to the finance service.
func (s *delegationServer) exchange(t *testing.T, base string) int {
	t.Helper()
	status, _, _ := s.post(t, proxySecret, exchangeForm(base, "finance", "finance"))
	return status
}

func (s *delegationServer) wantStatus(t *testing.T, base string, want int) {
	t.Helper()
	if got := s.exchange(t, base); got != want {
		t.Errorf("status %d, want %d", got, want)
	}
}

func TestReload_RightRemoved(t *testing.T) {
	for file, content := range map[string]string{
		"delegations.yaml": financeRemoved, "users.yaml": aliceLeftFinance,
	} {
		t.Run(file, func(t *testing.T) {
			s := newDelegationServer(t)
			base := s.base(t, "alice-finance")
			s.wantStatus(t, base, http.StatusOK)
			before, err := os.ReadFile(filepath.Join(s.dir, file))
			if err != nil {
				t.Fatal(err)
			}
			s.write(t, file, content)
			s.wantStatus(t, base, http.StatusForbidden)
			s.write(t, file, string(before))
			s.wantStatus(t, base, http.StatusOK)
		})
	}
}

func TestReload_AgentRemoved(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	s.write(t, "delegations.yaml", "delegations: []\n")
	s.wantStatus(t, base, http.StatusForbidden)
}

// Git replaces a file and doesn't edit it. Here, the new one has the same
// size and time as the old one.
func TestReload_FileReplaced(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	s.wantStatus(t, base, http.StatusOK)

	path := filepath.Join(s.dir, "delegations.yaml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s.write(t, "new", strings.ReplaceAll(testDelegations, "[finance", "[another"))
	if err := os.Chtimes(filepath.Join(s.dir, "new"), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(s.dir, "new"), path); err != nil {
		t.Fatal(err)
	}
	s.wantStatus(t, base, http.StatusForbidden)
}

func TestReload_InvalidFileKeepsRights(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)

	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	s.write(t, "delegations.yaml", "delegations: [{agent: ")
	s.wantStatus(t, base, http.StatusOK)
	if err := os.Remove(filepath.Join(s.dir, "delegations.yaml")); err != nil {
		t.Fatal(err)
	}
	s.wantStatus(t, base, http.StatusOK)
	s.write(t, "delegations.yaml", financeRemoved)
	s.wantStatus(t, base, http.StatusForbidden)
	s.Close()
	if n := strings.Count(log.String(), "level=ERROR"); n != 2 || !strings.Contains(log.String(), "delegations.yaml") {
		t.Errorf("%d errors in the log, want 2 with the file name:\n%s", n, log.String())
	}
}

func TestReload_Concurrent(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 5 {
				if got := s.exchange(t, base); got != http.StatusOK && got != http.StatusForbidden {
					t.Errorf("status %d", got)
				}
			}
		})
	}
	for i := range 20 {
		s.write(t, "delegations.yaml", []string{financeRemoved, testDelegations}[i%2])
	}
	wg.Wait()
	s.wantStatus(t, base, http.StatusOK)
}

func TestDemoListener(t *testing.T) {
	tests := []struct {
		delegations, addr string
		want              bool
	}{
		{"", "", true},
		{"", ":8090", true},
		{"/cfg/delegations.yaml", "", false},
		{"/cfg/delegations.yaml", ":8090", true},
	}
	for _, tt := range tests {
		t.Setenv("DEMO_LISTEN_ADDR", tt.addr)
		if got := demoListenerOn(&config.Config{DelegationsFile: tt.delegations}); got != tt.want {
			t.Errorf("delegations %q, address %q: on = %v, want %v", tt.delegations, tt.addr, got, tt.want)
		}
	}
}

// A mistake in one file must not delay a change in the other one.
func TestReload_FilesAreIndependent(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	s.write(t, "delegations.yaml", "delegations: [{agent: ")
	s.wantStatus(t, base, http.StatusOK)
	s.write(t, "users.yaml", aliceLeftFinance)
	s.wantStatus(t, base, http.StatusForbidden)
}

func TestReload_InvalidUsersKeepRights(t *testing.T) {
	for name, content := range map[string]string{
		"empty": "", "wrong key": "users: [{id: alice, grops: [finance]}]",
	} {
		t.Run(name, func(t *testing.T) {
			s := newDelegationServer(t)
			base := s.base(t, "alice-finance")
			s.write(t, "users.yaml", content)
			s.wantStatus(t, base, http.StatusOK)
		})
	}
}
