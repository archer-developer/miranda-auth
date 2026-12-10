package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/sessions"
)

func TestIntrospect_ActiveForOwnClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, terminalToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code)
	resp := decode[introspectResponse](t, rec)
	require.True(t, resp.Active)
	require.Equal(t, "alice", resp.User.Username)
	require.False(t, resp.ExpiresAt.IsZero())
	require.False(t, resp.KeyBearing)
}

func TestIntrospect_ReportsKeyBearing(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.True(t, decode[introspectResponse](t, rec).KeyBearing)
}

func TestIntrospect_ForeignClientSessionInactive(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestIntrospect_UnknownTokenInactive(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": "nope"})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestLogout_IdempotentAndEndsSession(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	for range 2 {
		rec := e.call(t, terminalToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})
		require.Equal(t, http.StatusOK, rec.Code)
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestLogout_LocksKeyOnlyOnLastKeyBearingSession(t *testing.T) {
	e := newTestEnv(t)
	first := e.passwordLogin(t, mirandaToken, "alice")
	second := e.passwordLogin(t, mirandaToken, "alice")

	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": first})
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": second})
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestLogout_TerminalNeverLocksMirandasKey(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")
	terminal := e.passwordLogin(t, terminalToken, "alice")

	e.call(t, terminalToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": terminal})
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestExpiry_LocksKeyOnLastKeyBearingSession(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	e.passwordLogin(t, mirandaToken, "alice")
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	now = now.Add(2 * time.Hour)
	store.Reap(e.keyring.Lock)
	_, unlocked := e.keyring.Get("alice")
	require.False(t, unlocked, "the reaper locks the key in the cache, not just in /v1/keys")
}

func TestLogout_AfterExpiryStillLocksKey(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	session := e.passwordLogin(t, mirandaToken, "alice")
	now = now.Add(2 * time.Hour) // expired, not reaped yet

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code)
	_, unlocked := e.keyring.Get("alice")
	require.False(t, unlocked)
}
