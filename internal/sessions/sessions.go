// Package sessions is miranda-auth's in-memory login session store. Unlike
// Miranda's original internal/session, every session records which client
// created it (a session is only valid for that client) and whether it is
// "key-bearing": created by a login that left the user's master key
// unlocked. The key-lock invariant (extraction plan §4.3) is built on that
// flag: a user's key stays unlocked iff at least one live key-bearing
// session exists.
//
// The store keeps the invariant atomic by running the keyring calls itself
// (tryUnlock on create, onLastKeyBearing on destroy and reap) inside a
// per-username critical section. Lock order: the user's mutex, then mu.
// A login first reaps that user's expired sessions (with the callback set
// by WithLockCallback), so it cannot adopt a key that an expired session
// left in the cache before the reaper ran.
//
// Tokens are stored only as SHA-256 hashes. Nothing is persisted: a restart
// logs everyone out, as Miranda does today (extraction plan §4.5).
package sessions

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

const tokenBytes = 32

// Session is one live login.
type Session struct {
	Username   string
	Client     string
	KeyBearing bool
	ExpiresAt  time.Time
}

// Store maps hashed session tokens to sessions.
type Store struct {
	mu        sync.Mutex
	sessions  map[[sha256.Size]byte]Session
	userLocks map[string]*sync.Mutex
	ttl       time.Duration
	now       func() time.Time
	// onExpiredKeyBearing locks a user's key when CreateWithUnlock reaps
	// that user's last key-bearing session. Nil disables that reap.
	onExpiredKeyBearing func(username string)
}

// Option configures a Store.
type Option func(*Store)

// WithLockCallback sets the callback that locks a user's key when
// CreateWithUnlock reaps their last key-bearing session (expired, reaper
// not run yet). Production passes the same callback as to RunReaper.
// Without it, CreateWithUnlock does not reap, and a login whose unlock
// attempt fails can still find an expired session's key in the cache.
func WithLockCallback(onLastKeyBearing func(username string)) Option {
	return func(s *Store) { s.onExpiredKeyBearing = onLastKeyBearing }
}

// New creates a Store whose sessions expire ttl after creation.
func New(ttl time.Duration, opts ...Option) *Store {
	return NewWithClock(ttl, time.Now, opts...)
}

// NewWithClock is New with an injectable clock, for expiry tests.
func NewWithClock(ttl time.Duration, now func() time.Time, opts ...Option) *Store {
	s := &Store{
		sessions:  make(map[[sha256.Size]byte]Session),
		userLocks: make(map[string]*sync.Mutex),
		ttl:       ttl,
		now:       now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// CreateWithUnlock starts a session for an already-authenticated user and
// returns its token (shown to the client once, never stored in clear).
//
// tryUnlock is nil for verify-only clients. Otherwise it attempts the
// keyring unlock and reports whether the key is unlocked afterwards; that
// answer becomes the session's KeyBearing flag. It runs under the user's
// lock, so no logout or reap for the same user can interleave between the
// unlock and the insert.
//
// Before tryUnlock, and under the same lock, the user's expired sessions
// are reaped; if that ends their last key-bearing session, the
// WithLockCallback callback locks the key first. Otherwise an unlock
// attempt that unlocks nothing would still see the expired session's key
// in the cache and report the new session as key-bearing.
func (s *Store) CreateWithUnlock(username, client string, tryUnlock func() bool) (string, Session, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", Session{}, fmt.Errorf("sessions: generate token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)

	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()

	if s.onExpiredKeyBearing != nil {
		s.reapUserLocked(username, s.onExpiredKeyBearing)
	}
	keyBearing := tryUnlock != nil && tryUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	sess := Session{Username: username, Client: client, KeyBearing: keyBearing, ExpiresAt: s.now().Add(s.ttl)}
	s.sessions[hashToken(token)] = sess
	return token, sess, nil
}

// Get returns token's live session, only if client created it. Expired
// sessions read as inactive but stay in the map until Reap or Destroy
// removes them.
func (s *Store) Get(token, client string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[hashToken(token)]
	if !ok || sess.Client != client || !s.now().Before(sess.ExpiresAt) {
		return Session{}, false
	}
	return sess, true
}

// HasKeyBearing reports whether username has a live (unexpired)
// key-bearing session. Key release checks it, so a key cannot be released
// between a session's expiry and the next reaper run.
func (s *Store) HasKeyBearing(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasLiveKeyBearingLocked(username, s.now())
}

// WithUserLock runs fn under username's lock, so fn cannot interleave with
// a login, logout or reap for that user. Passkey deletion uses it to
// count keyring slots and delete one atomically.
func (s *Store) WithUserLock(username string, fn func() error) error {
	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()
	return fn()
}

// Destroy ends token's session if client created it (logout), expired or
// not. found is false for an unknown token or another client's session.
// If it was the user's last live key-bearing session, onLastKeyBearing
// runs under the user's lock before Destroy returns.
func (s *Store) Destroy(token, client string, onLastKeyBearing func(username string)) (username string, found bool) {
	h := hashToken(token)

	s.mu.Lock()
	sess, ok := s.sessions[h]
	s.mu.Unlock()
	if !ok || sess.Client != client {
		return "", false
	}

	userLock := s.userLock(sess.Username)
	userLock.Lock()
	defer userLock.Unlock()

	s.mu.Lock()
	// Re-read under the user's lock: a concurrent Destroy or Reap may have
	// removed it in between.
	sess, ok = s.sessions[h]
	if !ok {
		s.mu.Unlock()
		return "", false
	}
	delete(s.sessions, h)
	lastKeyBearing := sess.KeyBearing && !s.hasLiveKeyBearingLocked(sess.Username, s.now())
	s.mu.Unlock()

	if lastKeyBearing {
		onLastKeyBearing(sess.Username)
	}
	return sess.Username, true
}

// Reap removes every expired session. For each user whose last
// key-bearing session just expired, onLastKeyBearing runs under that
// user's lock.
func (s *Store) Reap(onLastKeyBearing func(username string)) {
	s.mu.Lock()
	now := s.now()
	affected := make(map[string]bool)
	for _, sess := range s.sessions {
		if !now.Before(sess.ExpiresAt) {
			affected[sess.Username] = true
		}
	}
	s.mu.Unlock()

	for _, username := range slices.Sorted(maps.Keys(affected)) {
		s.reapUser(username, onLastKeyBearing)
	}
}

func (s *Store) reapUser(username string, onLastKeyBearing func(username string)) {
	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()
	s.reapUserLocked(username, onLastKeyBearing)
}

// reapUserLocked removes username's expired sessions and runs
// onLastKeyBearing if that ended their last key-bearing session. The
// caller holds username's lock.
func (s *Store) reapUserLocked(username string, onLastKeyBearing func(username string)) {
	s.mu.Lock()
	now := s.now()
	expiredKeyBearing := false
	for h, sess := range s.sessions {
		if sess.Username != username || now.Before(sess.ExpiresAt) {
			continue
		}
		delete(s.sessions, h)
		expiredKeyBearing = expiredKeyBearing || sess.KeyBearing
	}
	lastKeyBearing := expiredKeyBearing && !s.hasLiveKeyBearingLocked(username, now)
	s.mu.Unlock()

	if lastKeyBearing {
		onLastKeyBearing(username)
	}
}

// RunReaper calls Reap every interval until ctx is done. Run it in its own
// goroutine.
func (s *Store) RunReaper(ctx context.Context, interval time.Duration, onLastKeyBearing func(username string)) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			s.Reap(onLastKeyBearing)
		}
	}
}

// userLock returns username's mutex, creating it on first use. Usernames
// reach the store only after authentication, so the map is bounded by the
// configured users.
func (s *Store) userLock(username string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.userLocks[username]
	if !ok {
		l = &sync.Mutex{}
		s.userLocks[username] = l
	}
	return l
}

func (s *Store) hasLiveKeyBearingLocked(username string, now time.Time) bool {
	for _, sess := range s.sessions {
		if sess.KeyBearing && sess.Username == username && now.Before(sess.ExpiresAt) {
			return true
		}
	}
	return false
}

func hashToken(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}
