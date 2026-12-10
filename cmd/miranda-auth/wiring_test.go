package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func TestResolveClients_MapsConfigAndTokens(t *testing.T) {
	clients, err := resolveClients([]config.ClientConfig{
		{ID: "miranda", TokenEnv: "T_M", AllowedOrigins: []string{"https://m"}, KeyRelease: true},
		{ID: "baby-terminal", TokenEnv: "T_B"},
	}, env(map[string]string{"T_M": "m-token", "T_B": "b-token"}))
	require.NoError(t, err)
	require.Len(t, clients, 2)
	require.Equal(t, "m-token", clients[0].Token)
	require.True(t, clients[0].KeyRelease)
	require.Equal(t, []string{"https://m"}, clients[0].AllowedOrigins)
	require.False(t, clients[1].KeyRelease)
}

func TestResolveClients_FailsOnEmptyToken(t *testing.T) {
	_, err := resolveClients([]config.ClientConfig{{ID: "miranda", TokenEnv: "T_M"}}, env(nil))
	require.ErrorContains(t, err, "T_M")
}

func TestResolveClients_FailsOnSharedTokenValue(t *testing.T) {
	_, err := resolveClients([]config.ClientConfig{
		{ID: "miranda", TokenEnv: "T_M"},
		{ID: "baby-terminal", TokenEnv: "T_B"},
	}, env(map[string]string{"T_M": "same", "T_B": "same"}))
	require.ErrorContains(t, err, "same token")
}

func openStores(t *testing.T) (*keyring.Store, *webauthn.Store) {
	t.Helper()
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "keyring.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = kr.Close() })
	wa, err := webauthn.Open(filepath.Join(dir, "webauthn.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = wa.Close() })
	return kr, wa
}

func TestCheckStores_FailsOnUnknownUser(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	require.NoError(t, kr.PutSlot(ctx, keyring.Slot{Username: "ghost", SlotType: keyring.SlotTypeWebAuthn, SlotRef: "c1", WrappedKey: []byte("k"), Nonce: []byte("n")}))
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	err = checkStores(ctx, reg, kr, wa, config.WebAuthnConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.ErrorContains(t, err, "ghost")
}

// ghostCredential is a minimal credential for SaveCredential (which takes
// *webauthnlib.Credential); the webauthn package's own testCredential is
// not visible from package main.
func ghostCredential() *webauthnlib.Credential {
	return &webauthnlib.Credential{ID: []byte("ghost-credential"), PublicKey: []byte("public-key")}
}

func TestCheckStores_FailsOnUnknownCredentialOwner(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	_, err := wa.EnsureUserHandle(ctx, "example.test", "ghost")
	require.NoError(t, err)
	require.NoError(t, wa.SaveCredential(ctx, "example.test", "ghost", "phone", ghostCredential()))
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	err = checkStores(ctx, reg, kr, wa, config.WebAuthnConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.ErrorContains(t, err, "ghost")
}

func TestCheckStores_HandleOnlyUnknownUserIsAWarning(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	_, err := wa.EnsureUserHandle(ctx, "example.test", "former-user")
	require.NoError(t, err)
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, checkStores(ctx, reg, kr, wa, config.WebAuthnConfig{}, slog.New(slog.NewTextHandler(&buf, nil))))
	require.Contains(t, buf.String(), "former-user")
	require.Contains(t, buf.String(), "level=WARN")
}

func TestCheckStores_ForeignRPIDCredentialIsAWarning(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	_, err := wa.EnsureUserHandle(ctx, "old.example.test", "alice")
	require.NoError(t, err)
	require.NoError(t, wa.SaveCredential(ctx, "old.example.test", "alice", "phone", ghostCredential()))
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, checkStores(ctx, reg, kr, wa,
		config.WebAuthnConfig{Enabled: true, RPID: "example.test"}, slog.New(slog.NewTextHandler(&buf, nil))))
	require.Contains(t, buf.String(), "level=WARN")
	require.Contains(t, buf.String(), "count=1")
}

func TestCheckStores_WarnsWhenWebAuthnDisabledButPasskeysStored(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	_, err := wa.EnsureUserHandle(ctx, "example.test", "alice")
	require.NoError(t, err)
	require.NoError(t, wa.SaveCredential(ctx, "example.test", "alice", "phone", ghostCredential()))
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, checkStores(ctx, reg, kr, wa, config.WebAuthnConfig{}, slog.New(slog.NewTextHandler(&buf, nil))))
	require.Contains(t, buf.String(), "level=WARN")
	require.Contains(t, buf.String(), "webauthn.enabled is false")

	buf.Reset()
	require.NoError(t, checkStores(ctx, reg, kr, wa,
		config.WebAuthnConfig{Enabled: true, RPID: "example.test"}, slog.New(slog.NewTextHandler(&buf, nil))))
	require.NotContains(t, buf.String(), "webauthn.enabled is false", "no warning once webauthn is on")
}

func TestCheckStores_NoDisabledWarningWithoutPasskeys(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, checkStores(ctx, reg, kr, wa, config.WebAuthnConfig{}, slog.New(slog.NewTextHandler(&buf, nil))))
	require.NotContains(t, buf.String(), "level=WARN")
}

func TestCheckStorageFiles(t *testing.T) {
	dir := t.TempDir()
	storage := config.StorageConfig{
		KeyringSQLitePath:  filepath.Join(dir, "keyring.db"),
		WebAuthnSQLitePath: filepath.Join(dir, "webauthn.db"),
		RequireExisting:    true,
	}
	err := checkStorageFiles(storage)
	require.ErrorContains(t, err, "keyring.db")
	require.ErrorContains(t, err, "webauthn.db")

	require.NoError(t, os.WriteFile(storage.KeyringSQLitePath, nil, 0o600))
	require.NoError(t, os.WriteFile(storage.WebAuthnSQLitePath, nil, 0o600))
	require.NoError(t, checkStorageFiles(storage))

	storage.RequireExisting = false
	storage.KeyringSQLitePath = filepath.Join(dir, "missing.db")
	require.NoError(t, checkStorageFiles(storage), "without require_existing a missing file is created on open")
}

func TestCheckStores_PassesForKnownUsers(t *testing.T) {
	ctx := t.Context()
	kr, wa := openStores(t)
	require.NoError(t, kr.PutSlot(ctx, keyring.Slot{Username: "alice", SlotType: keyring.SlotTypeWebAuthn, SlotRef: "c1", WrappedKey: []byte("k"), Nonce: []byte("n")}))
	_, err := wa.EnsureUserHandle(ctx, "example.test", "alice")
	require.NoError(t, err)
	reg, err := users.NewRegistry([]config.UserConfig{{Username: "alice", PasswordHash: "x"}})
	require.NoError(t, err)

	require.NoError(t, checkStores(ctx, reg, kr, wa,
		config.WebAuthnConfig{Enabled: true, RPID: "example.test"}, slog.New(slog.NewTextHandler(io.Discard, nil))))
}

func TestEnsureDataDir_CreatesAndTightensExistingDir(t *testing.T) {
	root := t.TempDir()

	created := filepath.Join(root, "new", "data")
	require.NoError(t, ensureDataDir(filepath.Join(created, "keyring.db")))
	requireMode(t, created, 0o700)

	existing := filepath.Join(root, "existing")
	require.NoError(t, os.Mkdir(existing, 0o755))
	require.NoError(t, os.Chmod(existing, 0o755)) // umask-proof
	require.NoError(t, ensureDataDir(filepath.Join(existing, "keyring.db")))
	requireMode(t, existing, 0o700)
}

func TestRestrictFiles_SetsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "keyring.db"), filepath.Join(dir, "webauthn.db")
	for _, p := range []string{a, b} {
		require.NoError(t, os.WriteFile(p, nil, 0o644))
		require.NoError(t, os.Chmod(p, 0o644))
	}
	require.NoError(t, restrictFiles(a, b))
	requireMode(t, a, 0o600)
	requireMode(t, b, 0o600)
}

func TestRestrictFiles_FailsOnMissingFile(t *testing.T) {
	require.Error(t, restrictFiles(filepath.Join(t.TempDir(), "missing.db")))
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, want, info.Mode().Perm(), path)
}

func TestEnsureDataDir_LeavesWorkingDirAlone(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o755))
	t.Chdir(dir)
	require.NoError(t, ensureDataDir("keyring.db"))
	requireMode(t, dir, 0o755)
}
