package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/sessions"
)

func TestKeys_ForbiddenForNonKeyReleaseClient(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, terminalToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))
}

func TestKeys_LockedForUnknownOrLoggedOutUser(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/bob", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// Between a session's expiry and the next reaper run the key is still in
// the cache; it must not be released.
func TestKeys_LockedOnceTheKeyBearingSessionExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	e.passwordLogin(t, mirandaToken, "alice")
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	now = now.Add(2 * time.Hour) // expired; the reaper has not run
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// retainingEnv is the API with keys.lock_on_expiry false, wired like
// production: the session store's expiry callback is a no-op, and key
// release skips the live-session check. The clock is settable.
func retainingEnv(t *testing.T) (*testEnv, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	noLock := func(string) {}
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now }, sessions.WithLockCallback(noLock))
	e := newTestEnv(t, func(d *Deps) {
		d.Sessions = store
		d.RetainKeysAfterExpiry = true
	})
	return e, &now
}

func TestKeys_RetainedKeyReleasedWithoutLiveSession(t *testing.T) {
	e, now := retainingEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")

	*now = now.Add(2 * time.Hour)
	e.sessions.Reap(func(string) {})
	require.False(t, e.sessions.HasKeyBearing("alice"))

	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, decode[keyResponse](t, rec).KeyHex, 64)
}

func TestKeys_RetainedModeStillLockedWhenKeyIsLocked(t *testing.T) {
	e, _ := retainingEnv(t)
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

func TestKeys_RetainedModeStillForbiddenForNonKeyReleaseClient(t *testing.T) {
	e, _ := retainingEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")
	rec := e.call(t, terminalToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusForbidden, rec.Code)
}

// Logout keeps locking the key on the user's last live key-bearing
// session when expiry does not.
func TestKeys_RetainedModeLogoutLocks(t *testing.T) {
	e, _ := retainingEnv(t)
	first := e.passwordLogin(t, mirandaToken, "alice")
	second := e.passwordLogin(t, mirandaToken, "alice")

	logout(t, e, first)
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code,
		"another live key-bearing session remains")

	logout(t, e, second)
	_, unlocked := e.keyring.Get("alice")
	require.False(t, unlocked)
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// Documented edge case: once every key-bearing session expired, the key
// stays unlocked; logging in and out again locks it.
func TestKeys_RetainedModeExpiredUserLocksOnNextLoginLogout(t *testing.T) {
	e, now := retainingEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")
	*now = now.Add(2 * time.Hour)
	e.sessions.Reap(func(string) {})
	_, unlocked := e.keyring.Get("alice")
	require.True(t, unlocked, "expiry does not lock")

	logout(t, e, e.passwordLogin(t, mirandaToken, "alice"))
	_, unlocked = e.keyring.Get("alice")
	require.False(t, unlocked)
}

func logout(t *testing.T, e *testEnv, session string) {
	t.Helper()
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
