package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/users"
)

// loginCeremony is a begun discoverable login, so a test can finish the
// same ceremony more than once.
type loginCeremony struct {
	id      string
	options *virtualwebauthn.AssertionOptions
}

// beginPasskeyLogin begins a discoverable login as the client owning token.
func (e *testEnv) beginPasskeyLogin(t *testing.T, token string) loginCeremony {
	t.Helper()
	rec := e.call(t, token, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	return loginCeremony{id: begin.ChallengeID, options: options}
}

// finishPasskeyLogin answers c as the client owning token, with the
// browser reporting origin.
func (e *testEnv) finishPasskeyLogin(t *testing.T, token, origin string, c loginCeremony, authenticator *virtualwebauthn.Authenticator, credential *virtualwebauthn.Credential) *httptest.ResponseRecorder {
	t.Helper()
	credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: origin}
	return e.call(t, token, http.MethodPost, "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": c.id,
		"credential":   json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *c.options)),
	})
}

// The client's allow-list is checked before Finish, so an assertion from a
// foreign origin doesn't consume the ceremony.
func TestWebAuthnFinish_RejectedOriginLeavesCeremonyUsable(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))
	c := e.beginPasskeyLogin(t, terminalToken)

	rejected := e.finishPasskeyLogin(t, terminalToken, mirandaOrigin, c, authenticator, credential)
	require.Equal(t, http.StatusForbidden, rejected.Code)
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rejected))

	accepted := e.finishPasskeyLogin(t, terminalToken, terminalOrigin, c, authenticator, credential)
	require.Equal(t, http.StatusOK, accepted.Code, accepted.Body.String())
}

func TestWebAuthnFinish_RejectsEmptyOrigin(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))
	c := e.beginPasskeyLogin(t, mirandaToken)

	rec := e.finishPasskeyLogin(t, mirandaToken, "", c, authenticator, credential)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rec))
}

// Every Finish failure is the caller's: 401, never 500.
func TestWebAuthnFinish_FailuresAre401(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))
	c := e.beginPasskeyLogin(t, mirandaToken)

	for _, id := range []string{"never-issued", ""} {
		unknown := c
		unknown.id = id
		rec := e.finishPasskeyLogin(t, mirandaToken, mirandaOrigin, unknown, authenticator, credential)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "challenge id %q", id)
		require.Equal(t, "INVALID_CEREMONY", errorCode(t, rec), "challenge id %q", id)
	}

	// A passkey the service never registered: a live ceremony, but the
	// assertion can't verify.
	unregistered := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	other := *authenticator
	other.AddCredential(unregistered)
	rec := e.finishPasskeyLogin(t, mirandaToken, mirandaOrigin, c, &other, &unregistered)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	require.Equal(t, "INVALID_ASSERTION", errorCode(t, rec))
}

func TestWebAuthnFinish_UserRemovedFromConfigGets401(t *testing.T) {
	var registry *users.Registry
	e := newTestEnv(t, func(d *Deps) { registry = d.Users })
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	require.NoError(t, err)
	bobOnly, err := users.NewRegistry([]config.UserConfig{{Username: "bob", PasswordHash: string(hash)}})
	require.NoError(t, err)
	*registry = *bobOnly // alice's passkey still verifies, but she is gone

	rec := e.passkeyLogin(t, mirandaToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	require.Equal(t, "INVALID_ASSERTION", errorCode(t, rec))
}

func TestWebAuthnRegister_ForbiddenForVerifyOnlyClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/register/begin",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))

	rec = e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/register/finish",
		map[string]any{"session_token": session, "credential": map[string]string{}})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))
}

func TestWebAuthnRegister_RejectsInactiveSession(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin",
		map[string]string{"session_token": "never-issued"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "INVALID_SESSION", errorCode(t, rec))
}

// Registration checks the client's allow-list before Finish (a rejected
// origin leaves the ceremony usable), and the ceremony is keyed by the
// session that began it.
func TestWebAuthnRegister_OriginAndSessionBinding(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	handle, ok, err := e.waStore.UserHandle(t.Context(), testRPID, "alice")
	require.NoError(t, err)
	require.True(t, ok)
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: handle})
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attestation := func(origin string) json.RawMessage {
		rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: origin}
		return json.RawMessage(virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *options))
	}

	// The RP accepts the terminal's origin, but the miranda client may not.
	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/finish",
		map[string]any{"session_token": session, "credential": attestation(terminalOrigin)})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rec))

	response := attestation(mirandaOrigin)
	otherSession := e.passwordLogin(t, mirandaToken, "alice")
	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/finish",
		map[string]any{"session_token": otherSession, "credential": response})
	require.Equal(t, http.StatusBadRequest, rec.Code, "another session of the same user can't finish the ceremony")
	require.Equal(t, "REGISTRATION_FAILED", errorCode(t, rec))

	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/finish",
		map[string]any{"session_token": session, "credential": response, "nickname": "phone"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestWebAuthnRegister_SavesForSessionUser(t *testing.T) {
	e := newTestEnv(t)
	e.registerPasskeyFor(t, "bob", e.passwordLogin(t, mirandaToken, "bob"))

	bob, err := e.waStore.ListForUser(t.Context(), testRPID, "bob")
	require.NoError(t, err)
	require.Len(t, bob, 1)
	alice, err := e.waStore.ListForUser(t.Context(), testRPID, "alice")
	require.NoError(t, err)
	require.Empty(t, alice)
}

func TestCeremonyKey_HashesTokenAndNamesClient(t *testing.T) {
	sum := sha256.Sum256([]byte("session-token"))
	require.Equal(t, "reg:miranda:"+hex.EncodeToString(sum[:]),
		ceremonyKey("reg", "miranda", secret.New("session-token")))
}
