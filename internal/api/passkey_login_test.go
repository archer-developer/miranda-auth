package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
)

func TestWebAuthnLogin_MirandaRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.passkeyLogin(t, mirandaToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	session := decode[sessionResponse](t, rec)
	require.Equal(t, "alice", session.User.Username)

	introspect := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect",
		map[string]string{"session_token": session.SessionToken})
	require.True(t, decode[introspectResponse](t, introspect).Active)
}

func TestWebAuthnLogin_TerminalFromItsOwnOrigin(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.passkeyLogin(t, terminalToken, terminalOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestWebAuthnFinish_RejectsOriginNotAllowedForClient(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	// A valid passkey ceremony that ran on Miranda's origin, relayed by the
	// terminal: the RP accepts the origin, but the terminal client may not.
	rec := e.passkeyLogin(t, terminalToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rec))
}

func TestWebAuthnLogin_WithoutPRFDoesNotUnlock(t *testing.T) {
	e := newTestEnv(t)
	bootstrap := e.passwordLogin(t, mirandaToken, "alice")
	authenticator, credential := e.registerPasskey(t, bootstrap)
	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": bootstrap})
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	// virtualwebauthn doesn't simulate PRF, so this login carries no PRF
	// output: a valid session, but not key-bearing.
	rec := e.passkeyLogin(t, mirandaToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestWebAuthnFinish_RejectsMalformedCredential(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish",
		map[string]any{"challenge_id": "never-issued", "credential": map[string]string{}})
	require.Equal(t, http.StatusBadRequest, rec.Code, "an unparsable credential fails before the ceremony lookup")
	require.Equal(t, "BAD_CREDENTIAL", errorCode(t, rec))
}

func TestWebAuthnFinish_ChallengeIsSingleUse(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: mirandaOrigin}
	finish := map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)),
	}

	first := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish", finish)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	replay := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish", finish)
	require.Equal(t, http.StatusUnauthorized, replay.Code, "a consumed challenge must not log in twice")
	require.Equal(t, "INVALID_CEREMONY", errorCode(t, replay))
}

func TestWebAuthnFinish_CeremonyBoundToBeginningClient(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	// Miranda begins; the terminal tries to finish with an assertion made
	// on its own origin, so only the ceremony binding can stop it.
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: terminalOrigin}

	finish := e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)),
	})
	require.Equal(t, http.StatusUnauthorized, finish.Code)
	require.Equal(t, "INVALID_CEREMONY", errorCode(t, finish))

	// The wrong client's attempt didn't consume it: Miranda still finishes.
	ownFinish := e.finishPasskeyLogin(t, mirandaToken, mirandaOrigin,
		loginCeremony{id: begin.ChallengeID, options: options}, authenticator, credential)
	require.Equal(t, http.StatusOK, ownFinish.Code, ownFinish.Body.String())
}

// virtualwebauthn can't produce PRF output, so the verify-only rule is
// tested on the helper that decides whether a passkey login unlocks.
func TestPRFUnlocker_IgnoresPRFFromVerifyOnlyClient(t *testing.T) {
	var buf bytes.Buffer
	s := &server{Deps: Deps{Logger: slog.New(slog.NewTextHandler(&buf, nil))}}

	unlock := s.prfUnlocker(t.Context(), Client{ID: "baby-terminal"}, "alice", []byte("credential"), testPRFOutput)
	require.Nil(t, unlock, "a verify-only client's login never unlocks")
	require.Contains(t, buf.String(), "PRF output from a verify-only client ignored")

	buf.Reset()
	require.Nil(t, s.prfUnlocker(t.Context(), Client{ID: "baby-terminal"}, "alice", []byte("credential"), nil))
	require.Empty(t, buf.String(), "no warning when the browser sent no PRF")

	require.NotNil(t, s.prfUnlocker(t.Context(), Client{ID: "miranda", KeyRelease: true}, "alice", []byte("credential"), testPRFOutput))
}

func TestWebAuthn_DisabledReturns404(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.WebAuthn = nil })
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "WEBAUTHN_DISABLED", errorCode(t, rec))
}
