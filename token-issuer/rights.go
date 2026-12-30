package main

import (
	"log/slog"
	"os"
	"sync"

	"github.com/redhat-et/zero-trust-agents-v2/internal/config"
)

// rights are who may do what: users by ID, agents by SPIFFE ID.
type rights struct {
	users  map[string]config.User
	agents map[string]config.Delegation
}

// rightsFiles reads the rights from the users file and the delegations file.
type rightsFiles struct {
	mu     sync.Mutex
	users  watchedFile[map[string]config.User]
	agents watchedFile[map[string]config.Delegation]
}

func newRightsFiles(users, delegations string) *rightsFiles {
	f := &rightsFiles{}
	f.users.path, f.users.load = users, config.LoadUsersStrict
	f.agents.path, f.agents.load = delegations, config.LoadDelegations
	return f
}

// current returns the rights. The maps must not be changed.
func (f *rightsFiles) current() rights {
	f.mu.Lock()
	defer f.mu.Unlock()
	return rights{users: f.users.current(), agents: f.agents.current()}
}

// watchedFile reads a file again after a change. If the file is not valid,
// its last valid content stays: one mistake must not stop all agents.
type watchedFile[T any] struct {
	path  string
	load  func(path string) (T, error)
	read  os.FileInfo // the file when value was read, nil at first
	value T
}

func (f *watchedFile[T]) current() T {
	// Look before reading: a change in between is then found next time.
	info, err := os.Stat(f.path)
	if err == nil && sameFile(info, f.read) {
		return f.value
	}
	var value T
	if err == nil {
		value, err = f.load(f.path)
	}
	if err != nil {
		slog.Error("file is not valid, its last valid content stays", "file", f.path, "err", err)
		return f.value
	}
	f.value, f.read = value, info
	slog.Info("file loaded", "file", f.path)
	return f.value
}

func sameFile(a, b os.FileInfo) bool {
	return b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
