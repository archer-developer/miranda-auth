package api

import (
	"bytes"
	"log/slog"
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

func TestClientAuth_RejectsMalformedAuthorizationHeader(t *testing.T) {
	e := newTestEnv(t)
	for _, header := range []string{"Basic " + mirandaToken, "Bearer ", "Bearer", mirandaToken} {
		req := httptest.NewRequest(http.MethodGet, "/v1/info", http.NoBody)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code, header)
		require.Equal(t, "UNAUTHORIZED_CLIENT", errorCode(t, rec), header)
	}
}

func TestUnknownV1Route_JSONNotFound(t *testing.T) {
	e := newTestEnv(t)

	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/no-such-endpoint", nil)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.Equal(t, "NOT_FOUND", errorCode(t, rec))

	rec = e.call(t, "", http.MethodGet, "/v1/no-such-endpoint", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code, "the catch-all sits behind client auth")
}

func TestRequestLog_OmitsTokenAndBody(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) {
		d.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	const bodySecret = "body-secret-value"

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/users", map[string]string{"password": bodySecret})
	require.NotEqual(t, http.StatusUnauthorized, rec.Code)
	e.call(t, "wrong-token-value", http.MethodGet, "/v1/info", map[string]string{"password": bodySecret})

	logged := buf.String()
	require.Contains(t, logged, "client=miranda", "the request line was written")
	require.NotContains(t, logged, mirandaToken)
	require.NotContains(t, logged, "wrong-token-value")
	require.NotContains(t, logged, bodySecret)
}

func TestRequestLog_CarriesErrorCode(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) {
		d.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	})

	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/no-such-endpoint", nil)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Contains(t, buf.String(), "code=NOT_FOUND")

	buf.Reset()
	rec = e.call(t, mirandaToken, http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, buf.String(), `code=""`, "a successful request has no error code")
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

	rec, ok = decodeBody(`{"username":"alice"}` + "\n")
	require.True(t, ok, "trailing whitespace is fine")
	require.Equal(t, http.StatusOK, rec.Code)

	for _, body := range []string{
		`{"username":"alice","extra":"x"}`,
		`{"username":"alice"} {}`,
		`{"username":"alice"} garbage`,
		`{"username":"` + strings.Repeat("a", maxBodyBytes) + `"}`,
	} {
		rec, ok = decodeBody(body)
		require.False(t, ok, body[:min(len(body), 40)])
		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Equal(t, "BAD_REQUEST", errorCode(t, rec))
	}
}
