package keyring

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUsernames_DistinctAndSorted(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	for _, slot := range []Slot{
		{Username: "bob", SlotType: SlotTypeWebAuthn, SlotRef: "cred-b", WrappedKey: []byte("k"), Nonce: []byte("n")},
		{Username: "alice", SlotType: SlotTypeWebAuthn, SlotRef: "cred-a1", WrappedKey: []byte("k"), Nonce: []byte("n")},
		{Username: "alice", SlotType: SlotTypeWebAuthn, SlotRef: "cred-a2", WrappedKey: []byte("k"), Nonce: []byte("n")},
	} {
		require.NoError(t, s.PutSlot(ctx, slot))
	}

	names, err := s.Usernames(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"alice", "bob"}, names)
}

func TestUsernames_EmptyStore(t *testing.T) {
	names, err := openTestStore(t).Usernames(t.Context())
	require.NoError(t, err)
	require.Empty(t, names)
}
