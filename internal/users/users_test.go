package users

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
)

func hashFor(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(h)
}

func TestNewRegistry_RejectsEmptyAndDuplicateUsernames(t *testing.T) {
	_, err := NewRegistry([]config.UserConfig{{Username: ""}})
	require.ErrorContains(t, err, "empty username")

	_, err = NewRegistry([]config.UserConfig{{Username: "alice"}, {Username: "alice"}})
	require.ErrorContains(t, err, "duplicate username")
}

func TestAuthenticate_AcceptsCorrectPassword(t *testing.T) {
	r, err := NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: hashFor(t, "s3cret"), FullName: "Alice"}})
	require.NoError(t, err)

	u, ok := r.Authenticate("alice", "s3cret")
	require.True(t, ok)
	require.Equal(t, "alice", u.Username)
	require.Equal(t, "Alice", u.DisplayName())
}

func TestAuthenticate_RejectsWrongPasswordAndUnknownUser(t *testing.T) {
	r, err := NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: hashFor(t, "s3cret")}})
	require.NoError(t, err)

	_, ok := r.Authenticate("alice", "wrong")
	require.False(t, ok)
	_, ok = r.Authenticate("mallory", "s3cret")
	require.False(t, ok)
}

func TestRegistry_GetHasAll(t *testing.T) {
	r, err := NewRegistry([]config.UserConfig{{Username: "bob", PasswordHash: "x"}, {Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	_, ok := r.Get("alice")
	require.True(t, ok)
	require.True(t, r.Has("bob"))
	require.False(t, r.Has("carol"))

	all := r.All()
	require.Len(t, all, 2)
	require.Equal(t, "alice", all[0].Username, "All must be sorted by username")
	require.Equal(t, "bob", all[1].Username)
}

func TestDisplayName_FallsBackToUsername(t *testing.T) {
	require.Equal(t, "bob", User{Username: "bob"}.DisplayName())
}

func TestHashPassword_ProducesVerifiableBcrypt(t *testing.T) {
	h, err := HashPassword("s3cret")
	require.NoError(t, err)
	require.NoError(t, bcrypt.CompareHashAndPassword([]byte(h), []byte("s3cret")))
}
