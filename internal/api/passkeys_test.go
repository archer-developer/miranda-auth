package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/keyring"
)

func TestRegister_ForbiddenForNonKeyReleaseClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/register/begin", map[string]string{"session_token": session})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))
}

func TestRegister_RequiresLiveSession(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin", map[string]string{"session_token": "nope"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "INVALID_SESSION", errorCode(t, rec))
}

// Probe, list and delete are key_release-only, like registration.
func TestPasskeyManagement_ForbiddenForVerifyOnlyClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	for _, path := range []string{
		"/v1/webauthn/register/probe-begin",
		"/v1/webauthn/register/probe-finish",
		"/v1/webauthn/credentials/list",
		"/v1/webauthn/credentials/delete",
	} {
		rec := e.call(t, terminalToken, http.MethodPost, path, map[string]string{"session_token": session})
		require.Equal(t, http.StatusForbidden, rec.Code, path)
		require.Equal(t, "FORBIDDEN", errorCode(t, rec), path)
	}
}

func TestCredentials_ListAndDelete(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)

	list := e.listCredentials(t, session)
	require.Len(t, list, 1)
	require.Equal(t, "phone", list[0].Nickname)

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": list[0].ID})
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	require.Empty(t, e.listCredentials(t, session))
}

func TestCredentialsList_OnlySessionUsers(t *testing.T) {
	e := newTestEnv(t)
	e.registerPasskeyFor(t, "bob", e.passwordLogin(t, mirandaToken, "bob"))

	require.Empty(t, e.listCredentials(t, e.passwordLogin(t, mirandaToken, "alice")))
}

func TestCredentialsDelete_UserIsolation(t *testing.T) {
	e := newTestEnv(t)
	alice := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, alice)
	aliceCreds := e.listCredentials(t, alice)
	require.Len(t, aliceCreds, 1)

	bob := e.passwordLogin(t, mirandaToken, "bob")
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": bob, "credential_id": aliceCreds[0].ID})
	require.Equal(t, http.StatusNoContent, rec.Code, "indistinguishable from deleting a missing id")
	require.Len(t, e.listCredentials(t, alice), 1, "bob must not be able to delete alice's passkey")
	require.Empty(t, e.listCredentials(t, bob))
}

func TestCredentialsDelete_RejectsMalformedID(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": "not base64url!"})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.Equal(t, "BAD_REQUEST", errorCode(t, rec))
}

// attachSlot gives the credential a keyring slot, as a successful PRF probe
// would. The user's key must be warm.
func (e *testEnv) attachSlot(t *testing.T, username, credentialIDB64 string) []byte {
	t.Helper()
	id, err := base64.RawURLEncoding.DecodeString(credentialIDB64)
	require.NoError(t, err)
	require.NoError(t, e.keyring.AddPasskeySlot(t.Context(), username, id, testPRFOutput))
	return id
}

func TestCredentialsDelete_RemovesSlotWhenAnotherSlotRemains(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice") // password slot
	e.registerPasskey(t, session)
	credID := e.listCredentials(t, session)[0].ID
	id := e.attachSlot(t, "alice", credID)

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": credID})
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	has, err := e.keyring.HasPasskeySlot(ctx, "alice", id)
	require.NoError(t, err)
	require.False(t, has, "the slot is removed together with the passkey")
	n, err := e.keyring.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 1, n, "the password slot stays")
}

func TestCredentialsDelete_RefusesToRemoveLastKeySlot(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)
	credID := e.listCredentials(t, session)[0].ID
	e.attachSlot(t, "alice", credID)
	// Legacy/hand-edited data: drop the password slot so the passkey's slot
	// is the only one left.
	require.NoError(t, e.krStore.DeleteSlot(ctx, "alice", keyring.SlotTypePassword, ""))

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": credID})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, "LAST_KEY_SLOT", errorCode(t, rec))
	require.Len(t, e.listCredentials(t, session), 1, "neither the passkey nor its slot was deleted")
	n, err := e.keyring.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestProbe_BeginRejectsUnknownCredential(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": session, "credential_id": "AAAA"})
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "UNKNOWN_CREDENTIAL", errorCode(t, rec))
}

func TestProbe_BeginRejectsOtherUsersCredential(t *testing.T) {
	e := newTestEnv(t)
	bob := e.passwordLogin(t, mirandaToken, "bob")
	e.registerPasskeyFor(t, "bob", bob)
	bobsID := e.listCredentials(t, bob)[0].ID

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": e.passwordLogin(t, mirandaToken, "alice"), "credential_id": bobsID})
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	require.Equal(t, "UNKNOWN_CREDENTIAL", errorCode(t, rec))
}

func TestProbe_BeginReturnsOptionsForOwnCredential(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)
	id := e.listCredentials(t, session)[0].ID

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": session, "credential_id": id})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "public_key_options")
}

// probe is a begun PRF probe for alice's freshly registered passkey.
type probe struct {
	session       string
	credentialID  string
	options       *virtualwebauthn.AssertionOptions
	authenticator *virtualwebauthn.Authenticator
	credential    *virtualwebauthn.Credential
}

func (e *testEnv) beginProbe(t *testing.T) probe {
	t.Helper()
	session := e.passwordLogin(t, mirandaToken, "alice")
	authenticator, credential := e.registerPasskey(t, session)
	id := e.listCredentials(t, session)[0].ID

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": session, "credential_id": id})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	return probe{session: session, credentialID: id, options: options, authenticator: authenticator, credential: credential}
}

// finishProbe answers p with the browser reporting origin. A non-nil prf
// is added as the assertion's PRF client-extension result, which
// virtualwebauthn can't produce itself (extension results aren't signed).
func (e *testEnv) finishProbe(t *testing.T, p probe, origin string, prf []byte) *httptest.ResponseRecorder {
	t.Helper()
	p.credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: origin}
	var response map[string]any
	require.NoError(t, json.Unmarshal([]byte(virtualwebauthn.CreateAssertionResponse(rp, *p.authenticator, *p.credential, *p.options)), &response))
	if prf != nil {
		response["clientExtensionResults"] = map[string]any{
			"prf": map[string]any{"results": map[string]string{"first": base64.RawURLEncoding.EncodeToString(prf)}},
		}
	}
	return e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-finish",
		map[string]any{"session_token": p.session, "credential": response})
}

// Registration adds no key slot; the probe does, from the PRF output.
func TestProbeFinish_AddsPasskeySlot(t *testing.T) {
	e := newTestEnv(t)
	p := e.beginProbe(t)
	id, err := base64.RawURLEncoding.DecodeString(p.credentialID)
	require.NoError(t, err)
	has, err := e.keyring.HasPasskeySlot(t.Context(), "alice", id)
	require.NoError(t, err)
	require.False(t, has, "registration alone adds no slot")

	rec := e.finishProbe(t, p, mirandaOrigin, testPRFOutput)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	has, err = e.keyring.HasPasskeySlot(t.Context(), "alice", id)
	require.NoError(t, err)
	require.True(t, has)
}

func TestProbeFinish_WithoutPRFIs422(t *testing.T) {
	e := newTestEnv(t)
	rec := e.finishProbe(t, e.beginProbe(t), mirandaOrigin, nil)
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	require.Equal(t, "NO_PRF", errorCode(t, rec))
}

// The client's allow-list is checked before Finish, so an assertion from a
// foreign origin doesn't consume the probe ceremony.
func TestProbeFinish_RejectedOriginLeavesCeremonyUsable(t *testing.T) {
	e := newTestEnv(t)
	p := e.beginProbe(t)

	rejected := e.finishProbe(t, p, terminalOrigin, testPRFOutput)
	require.Equal(t, http.StatusForbidden, rejected.Code, rejected.Body.String())
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rejected))

	accepted := e.finishProbe(t, p, mirandaOrigin, testPRFOutput)
	require.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
}

// Every Finish failure is the caller's: 4xx, never 500.
func TestProbeFinish_FailuresAre4xx(t *testing.T) {
	e := newTestEnv(t)
	p := e.beginProbe(t)

	// Another session of the same user has no probe ceremony.
	other := p
	other.session = e.passwordLogin(t, mirandaToken, "alice")
	rec := e.finishProbe(t, other, mirandaOrigin, testPRFOutput)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.Equal(t, "PROBE_FAILED", errorCode(t, rec))

	// The key went cold (e.g. a lock between begin and finish): the slot
	// can't be wrapped.
	e.keyring.Lock("alice")
	rec = e.finishProbe(t, p, mirandaOrigin, testPRFOutput)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, "SLOT_FAILED", errorCode(t, rec))

	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-finish",
		map[string]any{"session_token": p.session, "credential": map[string]string{}})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

// A passkey deleted while its probe is in flight (after the assertion
// verified, before the slot is written) must not get a slot: an orphaned
// slot would still count toward LAST_KEY_SLOT.
func TestProbeFinish_SkipsCredentialDeletedMidProbe(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	p := e.beginProbe(t)
	id, err := base64.RawURLEncoding.DecodeString(p.credentialID)
	require.NoError(t, err)

	afterProbeVerified = func() {
		rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
			map[string]string{"session_token": p.session, "credential_id": p.credentialID})
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	}
	t.Cleanup(func() { afterProbeVerified = nil })

	rec := e.finishProbe(t, p, mirandaOrigin, testPRFOutput)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, "SLOT_FAILED", errorCode(t, rec))

	has, err := e.keyring.HasPasskeySlot(ctx, "alice", id)
	require.NoError(t, err)
	require.False(t, has, "no slot for a deleted passkey")
	n, err := e.keyring.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 1, n, "only the password slot")
}
