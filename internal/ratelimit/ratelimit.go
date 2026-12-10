// Package ratelimit throttles failed password logins per (username, client)
// plus a per-client global cap. Keying per client means a brute-force
// through one backend (e.g. the baby terminal) can never lock the owner out
// of another (Miranda) — extraction plan §2. The global cap stops one
// client from spraying many usernames.
//
// Allow reserves an in-flight attempt, so parallel requests cannot all pass
// the check before any failure is recorded; Fail or Succeed settles it.
// An unsettled reservation is held until the process restarts (Sweep does
// not reclaim it); settle on every path, including errors and panics, e.g.
// with a deferred settle.
package ratelimit

import (
	"context"
	"slices"
	"sync"
	"time"
)

// inFlightRetry is the Retry-After hint when only in-flight attempts (not
// recorded failures) fill the budget: they settle within a bcrypt check.
const inFlightRetry = time.Second

type key struct{ username, client string }

// Limiter counts failures in a sliding window.
type Limiter struct {
	mu             sync.Mutex
	maxFailures    int
	window         time.Duration
	perClientMax   int
	now            func() time.Time
	byUser         map[key][]time.Time
	byClient       map[string][]time.Time
	pendingUser    map[key]int
	pendingClients map[string]int
}

// New creates a Limiter that blocks a (username, client) pair after
// maxFailures failures within window, and a whole client after
// perClientMax failures within window.
func New(maxFailures int, window time.Duration, perClientMax int) *Limiter {
	return NewWithClock(maxFailures, window, perClientMax, time.Now)
}

// NewWithClock is New with an injectable clock, for tests.
func NewWithClock(maxFailures int, window time.Duration, perClientMax int, now func() time.Time) *Limiter {
	return &Limiter{
		maxFailures:    maxFailures,
		window:         window,
		perClientMax:   perClientMax,
		now:            now,
		byUser:         make(map[key][]time.Time),
		byClient:       make(map[string][]time.Time),
		pendingUser:    make(map[key]int),
		pendingClients: make(map[string]int),
	}
}

// Allow reserves a login attempt for username through client. When it
// returns false, retryAfter says how long until an attempt can succeed.
// When it returns true, the caller must call Fail or Succeed exactly once.
// An unsettled reservation is held until the process restarts (Sweep does
// not reclaim it); settle on every path, including errors and panics, e.g.
// with a deferred settle.
func (l *Limiter) Allow(username, client string) (retryAfter time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)
	k := key{username, client}
	userFailures := l.pruneUser(k, cutoff)
	clientFailures := l.pruneClient(client, cutoff)

	// Evaluate both limits: a pair blocked only by in-flight attempts may
	// also sit under a client cap that holds far longer.
	userRetry, userBlocked := l.blocked(userFailures, l.pendingUser[k], l.maxFailures, now)
	clientRetry, clientBlocked := l.blocked(clientFailures, l.pendingClients[client], l.perClientMax, now)
	if userBlocked || clientBlocked {
		return max(userRetry, clientRetry), false
	}
	l.pendingUser[k]++
	l.pendingClients[client]++
	return 0, true
}

// Fail settles a reserved attempt as a failure. knownUser is whether
// username is configured: only then does it count towards the per-user
// limit. It always counts towards the per-client cap.
func (l *Limiter) Fail(username, client string, knownUser bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	k := key{username, client}
	l.release(k)
	if knownUser {
		l.byUser[k] = append(l.byUser[k], now)
	}
	l.byClient[client] = append(l.byClient[client], now)
}

// Succeed settles a reserved attempt as a success and clears the pair's
// failures. The per-client count is left alone: a success doesn't excuse
// other usernames' failures through the same client.
func (l *Limiter) Succeed(username, client string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	k := key{username, client}
	l.release(k)
	delete(l.byUser, k)
}

// Sweep drops every failure older than the window and every empty entry,
// so memory stays bounded by recent activity.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := l.now().Add(-l.window)
	for k := range l.byUser {
		l.pruneUser(k, cutoff)
	}
	for client := range l.byClient {
		l.pruneClient(client, cutoff)
	}
}

// RunSweeper calls Sweep every interval until ctx is done. Run it in its
// own goroutine.
func (l *Limiter) RunSweeper(ctx context.Context, interval time.Duration) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			l.Sweep()
		}
	}
}

// trackedKeys is the number of (username, client) and per-client failure
// lists, for tests.
func (l *Limiter) trackedKeys() (users, clients int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byUser), len(l.byClient)
}

// blocked reports whether failures plus in-flight attempts reach limit,
// and if so how long until the oldest failure leaves the window.
func (l *Limiter) blocked(failures []time.Time, pending, limit int, now time.Time) (time.Duration, bool) {
	if len(failures)+pending < limit {
		return 0, false
	}
	if len(failures) == 0 {
		return inFlightRetry, true
	}
	return failures[0].Add(l.window).Sub(now), true
}

func (l *Limiter) release(k key) {
	if l.pendingUser[k] <= 1 {
		delete(l.pendingUser, k)
	} else {
		l.pendingUser[k]--
	}
	if l.pendingClients[k.client] <= 1 {
		delete(l.pendingClients, k.client)
	} else {
		l.pendingClients[k.client]--
	}
}

func (l *Limiter) pruneUser(k key, cutoff time.Time) []time.Time {
	kept := pruneBefore(l.byUser[k], cutoff)
	if len(kept) == 0 {
		delete(l.byUser, k)
		return nil
	}
	l.byUser[k] = kept
	return kept
}

func (l *Limiter) pruneClient(client string, cutoff time.Time) []time.Time {
	kept := pruneBefore(l.byClient[client], cutoff)
	if len(kept) == 0 {
		delete(l.byClient, client)
		return nil
	}
	l.byClient[client] = kept
	return kept
}

// pruneBefore drops timestamps at or before cutoff; ts is in append
// (chronological) order.
func pruneBefore(ts []time.Time, cutoff time.Time) []time.Time {
	i := slices.IndexFunc(ts, func(t time.Time) bool { return t.After(cutoff) })
	if i < 0 {
		return nil
	}
	return ts[i:]
}
