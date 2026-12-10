package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

const (
	testRPID       = "auth.example.test"
	mirandaOrigin  = "https://auth.example.test"
	terminalOrigin = "https://baby.auth.example.test"
	mirandaToken   = "miranda-client-token"
	terminalToken  = "terminal-client-token"
	testPassword   = "correct horse battery"
)

type testEnv struct {
	handler  http.Handler
	sessions *sessions.Store
	keyring  *keyring.Service
	krStore  *keyring.Store
	waStore  *webauthn.Store
}

// newTestEnv builds the API over real SQLite stores in a temp dir, with
// users alice and bob (same password), a key-release "miranda" client and
// a verify-only "baby-terminal" client. opts may replace any dependency.
func newTestEnv(t *testing.T, opts ...func(*Deps)) *testEnv {
	t.Helper()

	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	require.NoError(t, err)
	registry, err := users.NewRegistry([]config.UserConfig{
		{Username: "alice", PasswordHash: string(hash), FullName: "Alice"},
		{Username: "bob", PasswordHash: string(hash)},
	})
	require.NoError(t, err)

	dir := t.TempDir()
	krStore, err := keyring.Open(filepath.Join(dir, "keyring.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = krStore.Close() })
	waStore, err := webauthn.Open(filepath.Join(dir, "webauthn.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = waStore.Close() })

	wa, err := webauthn.NewService(testRPID, "Test", []string{mirandaOrigin, terminalOrigin},
		waStore, webauthn.NewCeremonyStore(time.Minute), registry)
	require.NoError(t, err)

	deps := Deps{
		Clients: []Client{
			{ID: "miranda", Token: mirandaToken, AllowedOrigins: []string{mirandaOrigin}, KeyRelease: true},
			{ID: "baby-terminal", Token: terminalToken, AllowedOrigins: []string{terminalOrigin}},
		},
		Users:    registry,
		Sessions: sessions.New(time.Hour),
		Keyring:  keyring.NewService(krStore, keyring.NewCache()),
		WebAuthn: wa,
		Limiter:  ratelimit.New(3, time.Minute, 10),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, opt := range opts {
		opt(&deps)
	}
	return &testEnv{handler: New(deps), sessions: deps.Sessions, keyring: deps.Keyring, krStore: krStore, waStore: waStore}
}

// call sends a request as the client owning token ("" sends no
// Authorization header); body, when non-nil, is JSON-encoded.
func (e *testEnv) call(t *testing.T, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader = http.NoBody
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v), rec.Body.String())
	return v
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[errorBody](t, rec).Error.Code
}

// passwordLogin logs username in through the client owning token and
// returns the session token.
//
//nolint:unused // PENDING-T11-T14: first used by a later API task; drop this directive then.
func (e *testEnv) passwordLogin(t *testing.T, token, username string) string {
	t.Helper()
	rec := e.call(t, token, http.MethodPost, "/v1/login/password",
		map[string]string{"username": username, "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decode[sessionResponse](t, rec).SessionToken
}

// registerPasskey registers a virtual passkey for alice through the API as
// the miranda client. session must be a live miranda session for alice.
//
//nolint:unused // PENDING-T11-T14: first used by a later API task; drop this directive then.
func (e *testEnv) registerPasskey(t *testing.T, session string) (*virtualwebauthn.Authenticator, *virtualwebauthn.Credential) {
	t.Helper()
	return e.registerPasskeyFor(t, "alice", session)
}

// registerPasskeyFor is registerPasskey for any user; session must be a
// live miranda session for username.
//
//nolint:unused // PENDING-T11-T14: first used by a later API task; drop this directive then.
func (e *testEnv) registerPasskeyFor(t *testing.T, username, session string) (*virtualwebauthn.Authenticator, *virtualwebauthn.Credential) {
	t.Helper()
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)

	handle, ok, err := e.waStore.UserHandle(t.Context(), testRPID, username)
	require.NoError(t, err)
	require.True(t, ok)

	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: mirandaOrigin}
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: handle})
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	response := virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *options)

	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/finish", map[string]any{
		"session_token": session,
		"credential":    json.RawMessage(response),
		"nickname":      "phone",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	authenticator.AddCredential(credential)
	return &authenticator, &credential
}

// passkeyLogin runs a discoverable login through the client owning token,
// with the browser reporting origin.
//
//nolint:unused // PENDING-T11-T14: first used by a later API task; drop this directive then.
func (e *testEnv) passkeyLogin(t *testing.T, token, origin string, authenticator *virtualwebauthn.Authenticator, credential *virtualwebauthn.Credential) *httptest.ResponseRecorder {
	t.Helper()
	rec := e.call(t, token, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)

	credential.Counter++ // a real authenticator increments on every use
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: origin}
	response := virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)

	return e.call(t, token, http.MethodPost, "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(response),
	})
}

//nolint:unused // PENDING-T11-T14: first used by a later API task; drop this directive then.
func (e *testEnv) listCredentials(t *testing.T, session string) []webauthn.CredentialInfo {
	t.Helper()
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/list",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decode[struct {
		Credentials []webauthn.CredentialInfo `json:"credentials"`
	}](t, rec).Credentials
}
