package webauthn

import (
	"encoding/json"
	"testing"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
)

func TestAssertionOrigin_ReadsClientDataOrigin(t *testing.T) {
	ctx := t.Context()
	svc, store := newTestService(t)
	authenticator, credential := registerVirtualPasskey(t, ctx, svc, store, "archer", "session-token-origin")

	assertion, _, err := svc.BeginDiscoverableLogin(ctx)
	require.NoError(t, err)
	assertionJSON, err := json.Marshal(assertion)
	require.NoError(t, err)
	options, err := virtualwebauthn.ParseAssertionOptions(string(assertionJSON))
	require.NoError(t, err)

	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: testOrigin}
	response := virtualwebauthn.CreateAssertionResponse(rp, authenticator, credential, *options)

	origin, err := AssertionOrigin([]byte(response))
	require.NoError(t, err)
	require.Equal(t, testOrigin, origin)
}

func TestAttestationOrigin_ReadsClientDataOrigin(t *testing.T) {
	ctx := t.Context()
	svc, store := newTestService(t)

	creation, err := svc.BeginRegistration(ctx, "archer", "session-token-attest")
	require.NoError(t, err)
	creationJSON, err := json.Marshal(creation)
	require.NoError(t, err)
	options, err := virtualwebauthn.ParseAttestationOptions(string(creationJSON))
	require.NoError(t, err)
	handle, ok, err := store.UserHandle(ctx, testRPID, "archer")
	require.NoError(t, err)
	require.True(t, ok)

	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: testOrigin}
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: handle})
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	response := virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *options)

	origin, err := AttestationOrigin([]byte(response))
	require.NoError(t, err)
	require.Equal(t, testOrigin, origin)
}

func TestOrigin_RejectsMalformedBody(t *testing.T) {
	_, err := AssertionOrigin([]byte(`{}`))
	require.Error(t, err)
	_, err = AttestationOrigin([]byte(`not json`))
	require.Error(t, err)
}
