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
