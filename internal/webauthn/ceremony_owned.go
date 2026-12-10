package webauthn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

// ErrCeremonyNotFound means a ceremony id is unknown, expired, already
// used, or was begun by a different owner (client). The API maps it to
// 401 INVALID_CEREMONY.
var ErrCeremonyNotFound = errors.New("webauthn: ceremony expired, not found or owned by another client")

// Sweep drops every expired entry. Take only removes entries that are
// read, so without a sweeper abandoned ceremonies would stay forever.
func (c *CeremonyStore) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for key, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, key)
		}
	}
}

// RunSweeper calls Sweep every interval until ctx is done. Run it in its
// own goroutine.
func (c *CeremonyStore) RunSweeper(ctx context.Context, interval time.Duration) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			c.Sweep()
		}
	}
}

// Len is the number of stored entries, live or expired.
func (c *CeremonyStore) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// has reports whether key holds an unexpired entry, without consuming it.
func (c *CeremonyStore) has(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return ok && !time.Now().After(e.expiresAt)
}

// BeginDiscoverableLoginFor is BeginDiscoverableLogin with the ceremony
// bound to owner (the calling client's id): only
// FinishDiscoverableLoginFor with the same owner can complete it. The
// returned ceremony id is what the client echoes back.
func (s *Service) BeginDiscoverableLoginFor(ctx context.Context, owner string) (*protocol.CredentialAssertion, string, error) {
	assertion, ceremonyID, err := s.BeginDiscoverableLogin(ctx)
	if err != nil {
		return nil, "", err
	}
	data, ok := s.ceremony.Take(ceremonyID)
	if !ok {
		return nil, "", fmt.Errorf("webauthn: login ceremony vanished right after begin")
	}
	s.ceremony.Put(ownedKey(owner, ceremonyID), data)
	return assertion, ceremonyID, nil
}

// FinishDiscoverableLoginFor finishes a ceremony begun by
// BeginDiscoverableLoginFor with the same owner. A wrong owner gets
// ErrCeremonyNotFound and does not consume the ceremony.
func (s *Service) FinishDiscoverableLoginFor(ctx context.Context, owner, ceremonyID string, body []byte) (username string, credentialID, prfOutput []byte, err error) {
	key := ownedKey(owner, ceremonyID)
	if ceremonyID == "" || !s.ceremony.has(key) {
		return "", nil, nil, ErrCeremonyNotFound
	}
	return s.FinishDiscoverableLogin(ctx, key, body)
}

func ownedKey(owner, ceremonyID string) string {
	return "login:" + owner + ":" + ceremonyID
}
