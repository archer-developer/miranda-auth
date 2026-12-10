package api

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/users"
)

type passwordLoginRequest struct {
	Username string        `json:"username"`
	Password secret.String `json:"password"`
}

// handlePasswordLogin verifies a password. For key_release clients it also
// unlocks (or bootstraps) the user's keyring, best-effort as in Miranda's
// original login handler: a keyring failure never fails the login, the
// session just isn't key-bearing. Other clients only verify identity.
func (s *server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	var req passwordLoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	client := clientFrom(r)

	if retryAfter, ok := s.Limiter.Allow(req.Username, client.ID); !ok {
		writeRateLimited(w, retryAfter.Seconds())
		return
	}
	// Allow reserved an attempt that only Fail or Succeed releases; an
	// unsettled one is held until restart. Settle on every path: any exit
	// (error or panic) before an explicit settle counts as a failure, on the
	// per-client cap only unless the username is known to be configured.
	settled, knownUser := false, false
	defer func() {
		if !settled {
			s.Limiter.Fail(req.Username, client.ID, knownUser)
		}
	}()

	u, ok := s.Users.Authenticate(req.Username, req.Password.Value())
	if !ok {
		knownUser = s.Users.Has(req.Username) // the defer settles this as a failure
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}
	s.Limiter.Succeed(req.Username, client.ID)
	settled = true
	noteUser(r, u) // only now: req.Username could have been a password

	var tryUnlock func() bool
	if client.KeyRelease {
		tryUnlock = func() bool { return s.unlockWithPassword(r.Context(), u.Username, req.Password) }
	}
	s.issueSession(w, r, u, tryUnlock)
}

// unlockWithPassword runs under the user's session lock (see
// sessions.Store.CreateWithUnlock) and reports whether the key is unlocked
// afterwards.
//
// "UnlockWithPassword returned nil" is not the answer: for a user whose
// slots include no password slot it returns nil without unlocking anything
// (it refuses to mint a second key). So the answer is whether the cache
// holds the key now.
func (s *server) unlockWithPassword(ctx context.Context, username string, password secret.String) bool {
	if err := s.Keyring.UnlockWithPassword(ctx, username, password.Value()); err != nil {
		s.Logger.Warn("keyring: unlock with password failed", "username", username, "error", err)
	}
	return s.keyUnlocked(username)
}

// keyUnlocked reports whether username's master key is in the cache.
func (s *server) keyUnlocked(username string) bool {
	key, ok := s.Keyring.Get(username)
	clear(key) // Get returns an independent copy
	return ok
}

// issueSession creates a session bound to the calling client and writes the
// login response, the final step shared by every login method. tryUnlock
// is nil for logins that must not unlock the key.
func (s *server) issueSession(w http.ResponseWriter, r *http.Request, u users.User, tryUnlock func() bool) {
	token, sess, err := s.Sessions.CreateWithUnlock(u.Username, clientFrom(r).ID, tryUnlock)
	if err != nil {
		s.Logger.Error("sessions: create failed", "username", u.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		SessionToken: token,
		ExpiresAt:    sess.ExpiresAt,
		KeyBearing:   sess.KeyBearing,
		User:         viewOf(u),
	})
}

// writeRateLimited writes 429 RATE_LIMITED with a Retry-After header in
// whole seconds (rounded up, at least 1), so clients can say "try again in
// N minutes".
func writeRateLimited(w http.ResponseWriter, retryAfterSeconds float64) {
	seconds := max(1, int(math.Ceil(retryAfterSeconds)))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "RATE_LIMITED",
		fmt.Sprintf("too many failed attempts, try again in %d seconds", seconds))
}
