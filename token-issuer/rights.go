package main

import (
	"log/slog"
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
	loaded bool
	rights rights
}

// current returns the rights. The maps must not be changed.
func (f *rightsFiles) current() rights {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.loaded {
		r, err := f.load()
		if err != nil {
			slog.Error("rights are not valid", "err", err)
			return f.rights
		}
		f.rights, f.loaded = r, true
	}
	return f.rights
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
