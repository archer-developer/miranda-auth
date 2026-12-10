package webauthn

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCredentialAndHandleUsernames(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	// carol only started a registration (a handle row, no credential);
	// alice finished one.
	_, err := s.EnsureUserHandle(ctx, testRPID, "carol")
	require.NoError(t, err)
	_, err = s.EnsureUserHandle(ctx, testRPID, "alice")
	require.NoError(t, err)
	require.NoError(t, s.SaveCredential(ctx, testRPID, "alice", "phone", testCredential()))

	withCredentials, err := s.CredentialUsernames(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"alice"}, withCredentials)

	withHandles, err := s.HandleUsernames(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"alice", "carol"}, withHandles)
}

func TestCountForeignRPIDCredentials(t *testing.T) {
	ctx := t.Context()
	s := openTestStore(t)

	// Create the user rows first, in case webauthn_credentials references
	// webauthn_users (foreign keys are on).
	for _, rpid := range []string{testRPID, "old.example.com"} {
		_, err := s.EnsureUserHandle(ctx, rpid, "alice")
		require.NoError(t, err)
	}
	require.NoError(t, s.SaveCredential(ctx, testRPID, "alice", "phone", testCredential()))
	other := testCredential()
	other.ID = []byte("credential-under-another-rpid")
	require.NoError(t, s.SaveCredential(ctx, "old.example.com", "alice", "laptop", other))

	n, err := s.CountForeignRPIDCredentials(ctx, testRPID)
	require.NoError(t, err)
	require.Equal(t, 1, n)
}
