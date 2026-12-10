// Package users is miranda-auth's config-driven identity registry: who may
// log in, with which bcrypt password hash. Ported from Miranda's
// internal/users, keeping only the authentication part — Miranda keeps its
// own registry for HA/Telegram/language mappings (extraction plan §3).
//
// User and Registry keep Miranda's field and method names (Username,
// DisplayName, Get) so the ported internal/webauthn package compiles against
// this one with only an import-path change.
package users

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sync"

	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
)

// User is one configured household member.
type User struct {
	Username     string
	PasswordHash string
	FullName     string
}

// DisplayName is the full name, falling back to the bare username.
func (u User) DisplayName() string {
	if u.FullName != "" {
		return u.FullName
	}
	return u.Username
}

// Registry is the immutable set of configured users, keyed by username.
type Registry struct {
	byUsername map[string]User
}

// NewRegistry builds a Registry, rejecting empty or duplicate usernames.
// config.validate() already enforces the same rules for real config; this
// keeps the package safe to construct directly (tests, cmd/hashpw).
func NewRegistry(configs []config.UserConfig) (*Registry, error) {
	r := &Registry{byUsername: make(map[string]User, len(configs))}
	for _, c := range configs {
		if c.Username == "" {
			return nil, fmt.Errorf("users: a configured user has an empty username")
		}
		if _, exists := r.byUsername[c.Username]; exists {
			return nil, fmt.Errorf("users: duplicate username %q in config", c.Username)
		}
		r.byUsername[c.Username] = User{Username: c.Username, PasswordHash: c.PasswordHash, FullName: c.FullName}
	}
	return r, nil
}

// Get returns the user named username, if configured.
func (r *Registry) Get(username string) (User, bool) {
	u, ok := r.byUsername[username]
	return u, ok
}

// Has reports whether username is configured — the predicate the startup
// consistency check (internal/consistency) runs stored usernames through.
func (r *Registry) Has(username string) bool {
	_, ok := r.byUsername[username]
	return ok
}

// All returns every user, sorted by username.
func (r *Registry) All() []User {
	return slices.SortedFunc(maps.Values(r.byUsername), func(a, b User) int {
		return cmp.Compare(a.Username, b.Username)
	})
}

// Authenticate checks password against username's bcrypt hash.
func (r *Registry) Authenticate(username, password string) (User, bool) {
	u, ok := r.byUsername[username]
	if !ok || u.PasswordHash == "" {
		// Spend the same bcrypt work for an unknown user as for a known one,
		// so response timing doesn't reveal which usernames exist.
		_ = bcrypt.CompareHashAndPassword(dummyHash(), []byte(password))
		return User{}, false
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return User{}, false
	}
	return u, true
}

// dummyHash is a valid bcrypt hash at the default cost, computed once, used
// only to equalize Authenticate's timing for unknown usernames.
var dummyHash = sync.OnceValue(func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("miranda-auth timing equalizer"), bcrypt.DefaultCost)
	if err != nil {
		// Only possible for inputs over 72 bytes, which this constant isn't.
		panic(fmt.Sprintf("users: generate dummy hash: %v", err))
	}
	return h
})

// HashPassword returns a bcrypt hash of password at the default cost, for
// users[].password_hash (see cmd/hashpw).
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("users: hash password: %w", err)
	}
	return string(hash), nil
}
