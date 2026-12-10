package webauthn

import (
	"encoding/json"
	"testing"
	"time"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"
)

func TestCeremonyStore_SweepDropsExpiredEntries(t *testing.T) {
	c := NewCeremonyStore(time.Millisecond)
	c.Put("stale", webauthnlib.SessionData{})
	time.Sleep(5 * time.Millisecond)

	c.Sweep()
	require.Equal(t, 0, c.Len())
}

func TestCeremonyStore_SweepKeepsLiveEntries(t *testing.T) {
	c := NewCeremonyStore(time.Minute)
	c.Put("live", webauthnlib.SessionData{})

	c.Sweep()
	require.Equal(t, 1, c.Len())
}

func TestDiscoverableLoginFor_BoundToOwner(t *testing.T) {
	ctx := t.Context()
	svc, store := newTestService(t)
	authenticator, credential := registerVirtualPasskey(t, ctx, svc, store, "archer", "session-token-owned")

	assertion, ceremonyID, err := svc.BeginDiscoverableLoginFor(ctx, "miranda")
	require.NoError(t, err)
	assertionJSON, err := json.Marshal(assertion)
	require.NoError(t, err)
	options, err := virtualwebauthn.ParseAssertionOptions(string(assertionJSON))
	require.NoError(t, err)
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: testOrigin}
	credential.Counter++
	response := []byte(virtualwebauthn.CreateAssertionResponse(rp, authenticator, credential, *options))

	_, _, _, err = svc.FinishDiscoverableLoginFor(ctx, "baby-terminal", ceremonyID, response)
	require.ErrorIs(t, err, ErrCeremonyNotFound, "another client cannot finish this ceremony")

	username, _, _, err := svc.FinishDiscoverableLoginFor(ctx, "miranda", ceremonyID, response)
	require.NoError(t, err, "the wrong client's attempt did not consume the ceremony")
	require.Equal(t, "archer", username)

	_, _, _, err = svc.FinishDiscoverableLoginFor(ctx, "miranda", ceremonyID, response)
	require.ErrorIs(t, err, ErrCeremonyNotFound, "a ceremony is single-use")
}
