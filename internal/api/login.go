package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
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

// beginResponse carries WebAuthn options to the relaying backend, which
// hands public_key_options to the browser unchanged. ChallengeID is only
// set for login (registration is keyed by the session token).
type beginResponse struct {
	ChallengeID      string `json:"challenge_id,omitempty"`
	PublicKeyOptions any    `json:"public_key_options"`
}

type webauthnLoginFinishRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

func (s *server) requireWebAuthn(w http.ResponseWriter) bool {
	if s.WebAuthn == nil {
		writeError(w, http.StatusNotFound, "WEBAUTHN_DISABLED", "passkeys are disabled")
		return false
	}
	return true
}

// handleWebAuthnLoginBegin starts a discoverable (usernameless) login. The
// request has no body. The ceremony is bound to the calling client: only
// that client can finish it.
func (s *server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	assertion, challengeID, err := s.WebAuthn.BeginDiscoverableLoginFor(r.Context(), clientFrom(r).ID)
	if err != nil {
		s.Logger.Error("webauthn: begin login failed", "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{ChallengeID: challengeID, PublicKeyOptions: assertion})
}

// handleWebAuthnLoginFinish verifies the browser's assertion. The PRF
// output inside it unlocks the key only for key_release clients; other
// clients (the baby terminal) only ever verify identity, and their browser
// code must not request PRF at all.
//
// The origin check runs on the same bytes Finish verifies, and before it,
// so an assertion from a foreign origin doesn't consume the ceremony. Every
// Finish failure is the caller's problem as far as the response goes (401,
// never 500): an unknown/expired/other-client ceremony, a ceremony that
// vanished between the lookup and the take, or an assertion that doesn't
// verify.
func (s *server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req webauthnLoginFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	client := clientFrom(r)
	if !s.originAllowed(w, client, req.Credential, webauthn.AssertionOrigin) {
		return
	}

	username, credentialID, prfOutput, err := s.WebAuthn.FinishDiscoverableLoginFor(r.Context(), client.ID, req.ChallengeID, req.Credential)
	if errors.Is(err, webauthn.ErrCeremonyNotFound) {
		writeError(w, http.StatusUnauthorized, "INVALID_CEREMONY", "login ceremony expired, already used or begun by another client; start again")
		return
	}
	if err != nil {
		s.Logger.Warn("webauthn: discoverable login failed", "client", client.ID, "error", err)
		writeError(w, http.StatusUnauthorized, "INVALID_ASSERTION", "passkey login failed")
		return
	}
	u, ok := s.Users.Get(username)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_ASSERTION", "passkey login failed")
		return
	}
	noteUser(r, u) // the user the verified assertion resolved to
	s.issueSession(w, r, u, s.prfUnlocker(r.Context(), client, u.Username, credentialID, prfOutput))
}

// prfUnlocker returns the tryUnlock for a passkey login, or nil when the
// login must not unlock: the client lacks key_release. PRF output from
// such a client is ignored, with a warning, since its browser code should
// never have requested PRF. For a key_release client the session is
// key-bearing iff the key is in the cache afterwards (PRF may be absent,
// or the key already warm from another session).
func (s *server) prfUnlocker(ctx context.Context, client Client, username string, credentialID, prfOutput []byte) func() bool {
	if !client.KeyRelease {
		if len(prfOutput) > 0 {
			s.Logger.Warn("webauthn: PRF output from a verify-only client ignored; its browser code must not request PRF",
				"client", client.ID, "username", username)
		}
		return nil
	}
	return func() bool {
		if len(prfOutput) > 0 {
			if err := s.Keyring.UnlockWithPRF(ctx, username, credentialID, prfOutput); err != nil {
				s.Logger.Warn("keyring: unlock with prf failed", "username", username, "error", err)
			}
		}
		return s.keyUnlocked(username)
	}
}

// ceremonyKey keys a registration or probe ceremony by purpose, the
// calling client and a SHA-256 of the session token, so the raw token is
// never held as a map key and one client can't touch another's ceremony.
// purpose is a fixed word ("reg", "probe"), never "login": login ceremonies
// own the "login:" key prefix (see webauthn.ownedKey).
func ceremonyKey(purpose, clientID string, sessionToken secret.String) string {
	sum := sha256.Sum256([]byte(sessionToken.Value()))
	return purpose + ":" + clientID + ":" + hex.EncodeToString(sum[:])
}

// originAllowed checks that a ceremony response was produced on one of the
// calling client's own origins, writing the error response if not. An
// empty origin is never allowed.
func (s *server) originAllowed(w http.ResponseWriter, client Client, body []byte, extract func([]byte) (string, error)) bool {
	origin, err := extract(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_CREDENTIAL", "malformed passkey response")
		return false
	}
	if origin == "" || !slices.Contains(client.AllowedOrigins, origin) {
		s.Logger.Warn("webauthn: origin not allowed for client", "client", client.ID, "origin", origin)
		writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "this passkey ceremony ran on an origin this client may not use")
		return false
	}
	return true
}

// sessionUser resolves the calling client's session token to its user,
// writing 401 INVALID_SESSION if the session isn't live or its user is no
// longer configured.
func (s *server) sessionUser(w http.ResponseWriter, r *http.Request, token secret.String) (users.User, bool) {
	sess, ok := s.Sessions.Get(token.Value(), clientFrom(r).ID)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_SESSION", "session is not active")
		return users.User{}, false
	}
	u, ok := s.Users.Get(sess.Username)
	if !ok { // user removed from config since login
		writeError(w, http.StatusUnauthorized, "INVALID_SESSION", "session is not active")
		return users.User{}, false
	}
	noteUser(r, u) // resolved from the live session, never from the request
	return u, true
}
