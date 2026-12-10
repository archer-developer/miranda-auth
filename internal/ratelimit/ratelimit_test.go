package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newLimiter(maxFailures, perClientMax int) (*Limiter, *fakeClock) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return NewWithClock(maxFailures, 15*time.Minute, perClientMax, clock.Now), clock
}

// failN runs n allowed-then-failed attempts.
func failN(t *testing.T, l *Limiter, n int, username, client string, known bool) {
	t.Helper()
	for range n {
		_, ok := l.Allow(username, client)
		require.True(t, ok)
		l.Fail(username, client, known)
	}
}

func TestAllow_BlocksAfterMaxFailures(t *testing.T) {
	l, _ := newLimiter(3, 100)
	failN(t, l, 3, "alice", "baby-terminal", true)

	retryAfter, ok := l.Allow("alice", "baby-terminal")
	require.False(t, ok)
	require.Equal(t, 15*time.Minute, retryAfter, "the oldest failure leaves the window in 15 minutes")
}

func TestAllow_FailuresThroughOneClientNeverBlockAnother(t *testing.T) {
	l, _ := newLimiter(3, 100)
	failN(t, l, 3, "alice", "baby-terminal", true)

	_, ok := l.Allow("alice", "baby-terminal")
	require.False(t, ok)
	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestFail_UnknownUserCountsOnlyTowardsClientCap(t *testing.T) {
	l, _ := newLimiter(2, 100)
	failN(t, l, 5, "ghost", "miranda", false)

	_, ok := l.Allow("ghost", "miranda")
	require.True(t, ok, "unknown usernames have no per-user counter")
	l.Succeed("ghost", "miranda")
}

func TestAllow_WindowExpires(t *testing.T) {
	l, clock := newLimiter(2, 100)
	failN(t, l, 2, "alice", "miranda", true)
	_, ok := l.Allow("alice", "miranda")
	require.False(t, ok)

	clock.now = clock.now.Add(16 * time.Minute)
	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestSucceed_ClearsThatUsersFailures(t *testing.T) {
	l, _ := newLimiter(2, 100)
	failN(t, l, 1, "alice", "miranda", true)
	_, ok := l.Allow("alice", "miranda")
	require.True(t, ok)
	l.Succeed("alice", "miranda")
	failN(t, l, 1, "alice", "miranda", true)

	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestAllow_PerClientGlobalCap(t *testing.T) {
	l, _ := newLimiter(10, 3)
	failN(t, l, 1, "u1", "baby-terminal", false)
	failN(t, l, 1, "u2", "baby-terminal", true)
	failN(t, l, 1, "u3", "baby-terminal", false)

	_, ok := l.Allow("u4", "baby-terminal")
	require.False(t, ok, "spraying many usernames hits the per-client cap")
	_, ok = l.Allow("u4", "miranda")
	require.True(t, ok)
}

func TestAllow_ReservesInFlightAttempts(t *testing.T) {
	// A check-then-reserve race needs an unlucky interleaving, so repeat the
	// scenario: one round rarely exposes a non-atomic Allow, many rounds do.
	const (
		rounds   = 200
		attempts = 32
	)
	for range rounds {
		l, _ := newLimiter(3, 100)

		var allowed atomic.Int32
		var decided, settled sync.WaitGroup
		decided.Add(attempts)
		start := make(chan struct{})
		release := make(chan struct{})
		for range attempts {
			settled.Go(func() {
				<-start
				_, ok := l.Allow("alice", "miranda")
				if ok {
					allowed.Add(1)
				}
				decided.Done()
				if ok {
					<-release // a slow bcrypt check: everyone is in flight at once
					l.Fail("alice", "miranda", true)
				}
			})
		}
		close(start)
		decided.Wait() // every Allow has returned; the allowed ones are still in flight
		got := allowed.Load()
		close(release)
		settled.Wait()

		require.Equal(t, int32(3), got, "parallel guesses must not exceed max_failures")
		_, ok := l.Allow("alice", "miranda")
		require.False(t, ok)
	}
}

func TestFail_SettlesAtomically(t *testing.T) {
	// Attackers keep guessing while others' failures settle. If Fail released
	// the reservation before recording the failure, an Allow in that gap would
	// slip through. With a frozen clock nothing leaves the window, so exactly
	// max_failures attempts may ever be allowed.
	const (
		rounds    = 200
		attackers = 16
	)
	for range rounds {
		l, _ := newLimiter(3, 100)

		var allowed atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range attackers {
			wg.Go(func() {
				<-start
				for {
					if _, ok := l.Allow("alice", "miranda"); !ok {
						return
					}
					allowed.Add(1)
					l.Fail("alice", "miranda", true)
				}
			})
		}
		close(start)
		wg.Wait()

		require.Equal(t, int32(3), allowed.Load(), "a settling failure must never free a slot")
	}
}

func TestSweep_DropsExpiredEntries(t *testing.T) {
	l, clock := newLimiter(5, 100)
	failN(t, l, 1, "alice", "miranda", true)
	users, clients := l.trackedKeys()
	require.Equal(t, 1, users)
	require.Equal(t, 1, clients)

	clock.now = clock.now.Add(16 * time.Minute)
	l.Sweep()
	users, clients = l.trackedKeys()
	require.Equal(t, 0, users)
	require.Equal(t, 0, clients, "the per-client list is pruned too")
}

func TestSweep_KeepsPendingReservations(t *testing.T) {
	l, clock := newLimiter(1, 100)
	_, ok := l.Allow("alice", "miranda")
	require.True(t, ok)

	clock.now = clock.now.Add(16 * time.Minute)
	l.Sweep()
	_, ok = l.Allow("alice", "miranda")
	require.False(t, ok, "Sweep must not drop an in-flight reservation")

	l.Succeed("alice", "miranda")
	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestAllow_ClientCapRetryAfter(t *testing.T) {
	l, clock := newLimiter(10, 2)
	failN(t, l, 1, "u1", "miranda", false)
	clock.now = clock.now.Add(5 * time.Minute)
	failN(t, l, 1, "u2", "miranda", false)

	retryAfter, ok := l.Allow("u3", "miranda")
	require.False(t, ok)
	require.Equal(t, 10*time.Minute, retryAfter, "the client's oldest failure leaves the window in 10 minutes")
}

func TestAllow_ReportsLongerRetryWhenPairAndClientBothBlocked(t *testing.T) {
	l, _ := newLimiter(1, 2)
	failN(t, l, 1, "ghost", "miranda", false) // one recorded client failure
	_, ok := l.Allow("alice", "miranda")      // alice in flight: fills both budgets
	require.True(t, ok)

	retryAfter, ok := l.Allow("alice", "miranda")
	require.False(t, ok)
	require.Equal(t, 15*time.Minute, retryAfter,
		"the pair is blocked only in flight, but the client cap holds for the whole window")
	l.Succeed("alice", "miranda")
}
