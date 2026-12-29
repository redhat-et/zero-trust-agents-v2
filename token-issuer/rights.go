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
	users, delegations string

	mu     sync.Mutex
	read   [2]os.FileInfo // the files when rights was read, nil at first
	rights rights
}

// current returns the rights and reads the files again after a change. If
// they are not valid, the last valid rights stay: one mistake in the file must
// not stop all agents. The maps must not be changed.
func (f *rightsFiles) current() rights {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Look before reading: a change in between is then found next time.
	files, err := f.stat()
	if err == nil && sameFile(files[0], f.read[0]) && sameFile(files[1], f.read[1]) {
		return f.rights
	}
	var r rights
	if err == nil {
		r, err = f.load()
	}
	if err != nil {
		slog.Error("users or delegations are not valid, the last valid rights stay", "err", err)
		return f.rights
	}
	f.rights, f.read = r, files
	slog.Info("rights loaded", "users", len(r.users), "agents", len(r.agents))
	return f.rights
}

func (f *rightsFiles) stat() ([2]os.FileInfo, error) {
	users, err := os.Stat(f.users)
	if err != nil {
		return [2]os.FileInfo{}, err
	}
	delegations, err := os.Stat(f.delegations)
	return [2]os.FileInfo{users, delegations}, err
}

func sameFile(a, b os.FileInfo) bool {
	return b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (f *rightsFiles) load() (rights, error) {
	users, err := config.LoadUsers(f.users)
	if err != nil {
		return rights{}, err
	}
	agents, err := config.LoadDelegations(f.delegations)
	if err != nil {
		return rights{}, err
	}
	byID := make(map[string]config.User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	return rights{users: byID, agents: agents}, nil
}
