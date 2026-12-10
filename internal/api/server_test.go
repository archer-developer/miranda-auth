package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHealthz_UnauthenticatedAndTerse(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, "", http.MethodGet, "/healthz", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "ok\n", rec.Body.String())
}

func TestClientAuth_RejectsMissingAndWrongToken(t *testing.T) {
	e := newTestEnv(t)

	rec := e.call(t, "", http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "UNAUTHORIZED_CLIENT", errorCode(t, rec))

	rec = e.call(t, "not-a-client", http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "UNAUTHORIZED_CLIENT", errorCode(t, rec))
}

func TestInfo_ReportsWebAuthn(t *testing.T) {
	enabled := newTestEnv(t).call(t, terminalToken, http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusOK, enabled.Code)
	require.JSONEq(t, `{"webauthn_enabled":true}`, enabled.Body.String())

	disabled := newTestEnv(t, func(d *Deps) { d.WebAuthn = nil }).
		call(t, terminalToken, http.MethodGet, "/v1/info", nil)
	require.JSONEq(t, `{"webauthn_enabled":false}`, disabled.Body.String())
}

func TestUsers_ListsWithoutHashes(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodGet, "/v1/users", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"users":[{"username":"alice","full_name":"Alice"},{"username":"bob"}]}`, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "$2a$")
}

func TestDecodeJSON_RejectsUnknownFieldsAndOversizedBodies(t *testing.T) {
	decodeBody := func(body string) (*httptest.ResponseRecorder, bool) {
		var dst struct {
			Username string `json:"username"`
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		return rec, decodeJSON(rec, req, &dst)
	}

	rec, ok := decodeBody(`{"username":"alice"}`)
	require.True(t, ok)
	require.Equal(t, http.StatusOK, rec.Code, "nothing written on success")

	rec, ok = decodeBody(`{"username":"alice","extra":"x"}`)
	require.False(t, ok)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "BAD_REQUEST", errorCode(t, rec))

	rec, ok = decodeBody(`{"username":"` + strings.Repeat("a", maxBodyBytes) + `"}`)
	require.False(t, ok)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
