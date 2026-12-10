package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/ratelimit"
)

// testPRFOutput is a stand-in PRF result; virtualwebauthn cannot produce one,
// so tests that need a PRF slot call keyring.Service directly.
var testPRFOutput = bytes.Repeat([]byte{7}, 32)

func TestPasswordLogin_ReturnsSession(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decode[sessionResponse](t, rec)
	require.NotEmpty(t, resp.SessionToken)
	require.Equal(t, userView{Username: "alice", FullName: "Alice"}, resp.User)
	require.False(t, resp.ExpiresAt.IsZero())
	require.False(t, resp.KeyBearing, "a verify-only client never gets a key-bearing session")
	require.Contains(t, rec.Body.String(), `"key_bearing":false`)
}

func TestPasswordLogin_InvalidCredentials(t *testing.T) {
	e := newTestEnv(t)
	for _, body := range []map[string]string{
		{"username": "alice", "password": "wrong"},
		{"username": "mallory", "password": testPassword},
	} {
		rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password", body)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Equal(t, "INVALID_CREDENTIALS", errorCode(t, rec))
	}
}

func TestPasswordLogin_RejectsUnknownFields(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword, "extra": "x"})
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "BAD_REQUEST", errorCode(t, rec))
}

func TestLogin_RateLimited(t *testing.T) {
	e := newTestEnv(t) // limiter: 3 failures per (user, client), 10 per client
	for range 3 {
		e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
			map[string]string{"username": "alice", "password": "wrong"})
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "RATE_LIMITED", errorCode(t, rec))
	require.NotEmpty(t, rec.Header().Get("Retry-After"))

	// Failures through the terminal never lock alice out of Miranda.
	e.passwordLogin(t, mirandaToken, "alice")
}

func TestLogin_UnknownUsernamesDoNotLockRealUsers(t *testing.T) {
	e := newTestEnv(t)
	for range 3 {
		e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
			map[string]string{"username": "mallory", "password": "wrong"})
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "mallory", "password": "wrong"})
	require.Equal(t, http.StatusUnauthorized, rec.Code, "unknown names only count towards the per-client cap")
	e.passwordLogin(t, terminalToken, "alice")
}

// A held reservation counts against the limit like a failure, so with a
// budget of 3, two failed logins plus two leaked reservations would block
// the third attempt.
func TestLogin_FailedLoginReleasesItsReservation(t *testing.T) {
	e := newTestEnv(t) // limiter: 3 failures per (user, client)
	for range 2 {
		rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
			map[string]string{"username": "alice", "password": "wrong"})
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	e.passwordLogin(t, terminalToken, "alice")
}

// A login that panics between reserving and settling (here: a broken user
// registry) must still settle its reservation, or the pair stays blocked
// until restart.
func TestLogin_PanickingLoginReleasesItsReservation(t *testing.T) {
	limiter := ratelimit.New(3, time.Minute, 10)
	broken := newTestEnv(t, func(d *Deps) {
		d.Limiter = limiter
		d.Users = nil // Authenticate panics with a nil pointer dereference
	})
	for range 3 {
		require.Panics(t, func() {
			broken.call(t, terminalToken, http.MethodPost, "/v1/login/password",
				map[string]string{"username": "alice", "password": testPassword})
		})
	}

	healthy := newTestEnv(t, func(d *Deps) { d.Limiter = limiter })
	healthy.passwordLogin(t, terminalToken, "alice")
}

func TestPasswordLogin_KeyReleaseClientUnlocksKey(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.True(t, decode[sessionResponse](t, rec).KeyBearing)

	keyRec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusOK, keyRec.Code, keyRec.Body.String())
	require.Len(t, decode[keyResponse](t, keyRec).KeyHex, 64)
}

func TestNonKeyReleaseClient_NeverUnlocks(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// UnlockWithPassword returns nil without unlocking anything when the user
// has slots but no password slot (it refuses to mint a second key). Real
// users always have a password slot, but key_bearing must come from the
// cache, not from that nil. Legacy data shaped like this: a PRF-only user.
func TestPasswordLogin_NoPasswordSlotIsNotKeyBearing(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	require.NoError(t, e.keyring.UnlockWithPRF(ctx, "bob", []byte("bob-credential"), testPRFOutput))
	e.keyring.Lock("bob")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "bob", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.False(t, decode[sessionResponse](t, rec).KeyBearing, "unlock returned no error but unlocked nothing")

	n, err := e.keyring.CountSlots(ctx, "bob")
	require.NoError(t, err)
	require.Equal(t, 1, n, "no second master key was minted")
}

func TestLogs_NeverContainSecrets(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) { d.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })

	session := e.passwordLogin(t, mirandaToken, "alice")
	keyRec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	key := decode[keyResponse](t, keyRec).KeyHex
	e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})

	logs := buf.String()
	require.Contains(t, logs, "/v1/login/password", "requests must be logged")
	require.Contains(t, logs, "username=alice", "verified usernames are logged")
	for _, secret := range []string{testPassword, session, key, mirandaToken, terminalToken} {
		require.NotContains(t, logs, secret)
	}
}

func TestLogs_FailedLoginDoesNotLogTypedUsername(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) { d.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })

	// The user typed their password into the username field.
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "Tr0ub4dor&3", "password": "Tr0ub4dor&3"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	require.Contains(t, buf.String(), "/v1/login/password")
	require.NotContains(t, buf.String(), "Tr0ub4dor")
}
