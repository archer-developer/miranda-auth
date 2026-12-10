package keyring

import (
	"testing"

	"github.com/stretchr/testify/require"
)

var testCredentialID = []byte("credential-1")

func make32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestHasPasskeySlot(t *testing.T) {
	ctx := t.Context()
	svc := newTestService(t)
	require.NoError(t, svc.UnlockWithPRF(ctx, "alice", testCredentialID, make32(7)))

	has, err := svc.HasPasskeySlot(ctx, "alice", testCredentialID)
	require.NoError(t, err)
	require.True(t, has)

	has, err = svc.HasPasskeySlot(ctx, "alice", []byte("other-credential"))
	require.NoError(t, err)
	require.False(t, has)
}

func TestCountSlots(t *testing.T) {
	ctx := t.Context()
	svc := newTestService(t)
	require.NoError(t, svc.UnlockWithPassword(ctx, "alice", "hunter2"))
	require.NoError(t, svc.AddPasskeySlot(ctx, "alice", testCredentialID, make32(7)))

	n, err := svc.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 2, n)
}
