package sessions

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is a settable clock; tests advance it in the same goroutine
// that calls the store, so there is no data race.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newClockedStore(ttl time.Duration) (*Store, *fakeClock) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return NewWithClock(ttl, clock.Now), clock
}

// fakeKeyring stands in for keyring.Service: one "unlocked" flag per user.
type fakeKeyring struct {
	mu       sync.Mutex
	unlocked map[string]bool
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{unlocked: make(map[string]bool)} }

func (k *fakeKeyring) unlock(username string) func() bool {
	return func() bool {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.unlocked[username] = true
		return true
	}
}

func (k *fakeKeyring) lock(username string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unlocked[username] = false
}

func (k *fakeKeyring) isUnlocked(username string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.unlocked[username]
}

func TestCreateGet_RoundTrip(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, created, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.True(t, created.KeyBearing)
	require.True(t, kr.isUnlocked("alice"))

	sess, ok := s.Get(token, "miranda")
	require.True(t, ok)
	require.Equal(t, created, sess)
	require.Equal(t, Session{Username: "alice", Client: "miranda", KeyBearing: true, ExpiresAt: created.ExpiresAt}, sess)
}

func TestCreateWithUnlock_NilOrFailedUnlockIsNotKeyBearing(t *testing.T) {
	s, _ := newClockedStore(time.Hour)

	_, verifyOnly, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)
	require.False(t, verifyOnly.KeyBearing)

	_, failed, err := s.CreateWithUnlock("alice", "miranda", func() bool { return false })
	require.NoError(t, err)
	require.False(t, failed.KeyBearing)
	require.False(t, s.HasKeyBearing("alice"))
}

func TestGet_RejectsOtherClientUnknownAndEmpty(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	token, _, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)

	_, ok := s.Get(token, "miranda")
	require.False(t, ok, "a session is only valid for the client that created it")
	_, ok = s.Get("unknown", "baby-terminal")
	require.False(t, ok)
	_, ok = s.Get("", "baby-terminal")
	require.False(t, ok)
}

func TestGet_ExpiredIsInactive(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	token, _, err := s.CreateWithUnlock("alice", "miranda", nil)
	require.NoError(t, err)

	clock.now = clock.now.Add(time.Hour)
	_, ok := s.Get(token, "miranda")
	require.False(t, ok)
}

func TestHasKeyBearing_IgnoresExpiredSessions(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	require.True(t, s.HasKeyBearing("alice"))

	clock.now = clock.now.Add(time.Hour)
	require.False(t, s.HasKeyBearing("alice"), "an expired session must not keep the key releasable until the reaper runs")
}

func TestDestroy_LocksOnlyOnLastKeyBearingSession(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	first, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	second, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	username, found := s.Destroy(first, "miranda", kr.lock)
	require.Equal(t, "alice", username)
	require.True(t, found)
	require.True(t, kr.isUnlocked("alice"), "another key-bearing session is still live")

	_, found = s.Destroy(second, "miranda", kr.lock)
	require.True(t, found)
	require.False(t, kr.isUnlocked("alice"))
}

func TestDestroy_NonKeyBearingNeverLocks(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	terminal, _, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)

	_, found := s.Destroy(terminal, "baby-terminal", kr.lock)
	require.True(t, found)
	require.True(t, kr.isUnlocked("alice"))
}

func TestDestroy_AfterExpiryBeforeReapStillLocks(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(2 * time.Hour) // expired, reaper has not run yet
	_, found := s.Destroy(token, "miranda", kr.lock)
	require.True(t, found)
	require.False(t, kr.isUnlocked("alice"), "logging out an expired session still locks the key")
}

func TestDestroy_OtherClientAndUnknownAreNoops(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	username, found := s.Destroy(token, "baby-terminal", kr.lock)
	require.Empty(t, username)
	require.False(t, found)
	_, ok := s.Get(token, "miranda")
	require.True(t, ok, "another client must not be able to end this session")
	require.True(t, kr.isUnlocked("alice"))

	_, found = s.Destroy("unknown", "miranda", kr.lock)
	require.False(t, found)
}

func TestReap_LocksUsersWhoseLastKeyBearingSessionExpired(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	_, _, err = s.CreateWithUnlock("bob", "baby-terminal", nil)
	require.NoError(t, err)

	clock.now = clock.now.Add(2 * time.Hour)
	var locked []string
	s.Reap(func(u string) { locked = append(locked, u) })
	require.Equal(t, []string{"alice"}, locked)

	locked = nil
	s.Reap(func(u string) { locked = append(locked, u) })
	require.Empty(t, locked, "reaped sessions are gone")
}

func TestReap_KeepsKeyWhileAnotherKeyBearingSessionLives(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	clock.now = clock.now.Add(30 * time.Minute)
	later, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(45 * time.Minute) // first expired, second still live
	s.Reap(kr.lock)
	require.True(t, kr.isUnlocked("alice"))
	_, ok := s.Get(later, "miranda")
	require.True(t, ok)
}

// reportOnly stands in for a tryUnlock whose unlock attempt fails (e.g. the
// password slot no longer unwraps): it unlocks nothing and only reports
// whether the key is in the cache, as api's unlockWithPassword does.
func (k *fakeKeyring) reportOnly(username string) func() bool {
	return func() bool { return k.isUnlocked(username) }
}

// TestCreateWithUnlock_DoesNotAdoptKeyOfExpiredSession: a key-bearing
// session has expired but the reaper has not run yet, so the key is still
// cached. A login whose unlock attempt unlocks nothing must not find that
// stale key and come out key-bearing; the expired session is reaped and
// the key locked first.
func TestCreateWithUnlock_DoesNotAdoptKeyOfExpiredSession(t *testing.T) {
	kr := newFakeKeyring()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := NewWithClock(time.Hour, clock.Now, WithLockCallback(kr.lock))
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(2 * time.Hour) // expired, reaper has not run
	require.True(t, kr.isUnlocked("alice"), "precondition: the stale key is still cached")

	_, sess, err := s.CreateWithUnlock("alice", "miranda", kr.reportOnly("alice"))
	require.NoError(t, err)
	require.False(t, sess.KeyBearing, "a login that unlocked nothing must not adopt the expired session's key")
	require.False(t, kr.isUnlocked("alice"))
	require.False(t, s.HasKeyBearing("alice"))
}

func TestCreateWithUnlock_KeepsKeyWhileAnotherKeyBearingSessionLives(t *testing.T) {
	kr := newFakeKeyring()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := NewWithClock(time.Hour, clock.Now, WithLockCallback(kr.lock))
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	clock.now = clock.now.Add(30 * time.Minute)
	_, _, err = s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(45 * time.Minute) // first expired, second still live
	_, sess, err := s.CreateWithUnlock("alice", "miranda", kr.reportOnly("alice"))
	require.NoError(t, err)
	require.True(t, sess.KeyBearing, "the key is legitimately unlocked by the live session")
	require.True(t, kr.isUnlocked("alice"))
}

func TestRunReaper_LocksExpiredKeyBearingUser(t *testing.T) {
	s := New(10 * time.Millisecond)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	locked := make(chan string, 1)
	go s.RunReaper(ctx, 5*time.Millisecond, func(u string) { locked <- u })

	select {
	case u := <-locked:
		require.Equal(t, "alice", u)
	case <-time.After(2 * time.Second):
		t.Fatal("reaper did not lock the expired key-bearing user")
	}
}

// TestKeyLockInvariant_UnderConcurrentLoginLogout hammers one user with
// concurrent logins and logouts. Each unlock and lock is slowed down so a
// non-atomic implementation (unlock, then insert; delete, then lock)
// interleaves badly. At the end the key must be unlocked exactly when a
// live key-bearing session exists. Run with -race.
func TestKeyLockInvariant_UnderConcurrentLoginLogout(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	slowUnlock := func() bool {
		time.Sleep(time.Millisecond)
		return kr.unlock("alice")()
	}
	slowLock := func(u string) {
		time.Sleep(time.Millisecond)
		kr.lock(u)
	}

	const workers = 16
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			// assert, not require: FailNow must not run outside the test goroutine.
			for range 20 {
				token, _, err := s.CreateWithUnlock("alice", "miranda", slowUnlock)
				assert.NoError(t, err)
				// This worker's key-bearing session is live until its own
				// Destroy, so no concurrent logout may have locked the key.
				assert.True(t, kr.isUnlocked("alice"), "key locked while a key-bearing session is live")
				s.Destroy(token, "miranda", slowLock)
			}
			if i%2 == 0 { // half the workers leave one session behind
				_, _, err := s.CreateWithUnlock("alice", "miranda", slowUnlock)
				assert.NoError(t, err)
			}
		})
	}
	wg.Wait()

	require.True(t, s.HasKeyBearing("alice"))
	require.Equal(t, s.HasKeyBearing("alice"), kr.isUnlocked("alice"))

	// Log every remaining session out through the reaper path too.
	s2, clock := newClockedStore(time.Hour)
	_, _, err := s2.CreateWithUnlock("bob", "miranda", kr.unlock("bob"))
	require.NoError(t, err)
	clock.now = clock.now.Add(2 * time.Hour)
	s2.Reap(kr.lock)
	require.False(t, kr.isUnlocked("bob"))
}
