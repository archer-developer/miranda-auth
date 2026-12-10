package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/archer-developer/miranda-auth/internal/api"
	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/consistency"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

// resolveClients reads each client's token from the environment variable
// its token_env names. Fails closed on an empty token, and on two clients
// sharing one token value (the API couldn't tell them apart).
func resolveClients(cfgs []config.ClientConfig, getenv func(string) string) ([]api.Client, error) {
	clients := make([]api.Client, 0, len(cfgs))
	owner := make(map[string]string, len(cfgs))
	for _, c := range cfgs {
		token := getenv(c.TokenEnv)
		if token == "" {
			return nil, fmt.Errorf("main: environment variable %s (token_env of client %q) is not set — refusing to start with an empty client token", c.TokenEnv, c.ID)
		}
		if other, dup := owner[token]; dup {
			return nil, fmt.Errorf("main: clients %q and %q have the same token — give each client its own", other, c.ID)
		}
		owner[token] = c.ID
		clients = append(clients, api.Client{ID: c.ID, Token: token, AllowedOrigins: c.AllowedOrigins, KeyRelease: c.KeyRelease})
	}
	return clients, nil
}

// checkStorageFiles refuses to start when storage.require_existing is on
// and a database file is missing. Opening a missing file creates an empty
// database, and an empty keyring means the next login mints a new master
// key: everything encrypted under the old one is lost. In production this
// catches a first start before the files were copied from Miranda.
func checkStorageFiles(storage config.StorageConfig) error {
	if !storage.RequireExisting {
		return nil
	}
	var missing []string
	for _, path := range []string{storage.KeyringSQLitePath, storage.WebAuthnSQLitePath} {
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, path)
		} else if err != nil {
			return fmt.Errorf("main: stat %s: %w", path, err)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("main: storage.require_existing is true but %s missing — copy the databases from Miranda first (README, First deploy)", strings.Join(missing, ", "))
	}
	return nil
}

// checkStores is the startup consistency check (extraction plan §4.1).
// Fatal: keyring slots or passkey credentials owned by a user missing from
// config (a stranded key or passkey). Warnings: user handles with no
// credentials for unknown users (an unfinished registration or a removed
// user's leftovers, no key material), passkeys stored while
// webauthn.enabled is false (a forgotten setting after the cutover:
// passkey login silently off), and passkeys stored under a different
// rp_id.
func checkStores(ctx context.Context, registry *users.Registry, kr *keyring.Store, wa *webauthn.Store, wcfg config.WebAuthnConfig, logger *slog.Logger) error {
	keyringUsers, err := kr.Usernames(ctx)
	if err != nil {
		return fmt.Errorf("main: consistency check: %w", err)
	}
	credentialUsers, err := wa.CredentialUsernames(ctx)
	if err != nil {
		return fmt.Errorf("main: consistency check: %w", err)
	}
	if unknown := consistency.UnknownUsernames(registry.Has, keyringUsers, credentialUsers); len(unknown) > 0 {
		return fmt.Errorf("main: stored keyring/passkey data references users missing from config: %s — add them to users[] (a missing user strands their wrapped key)", strings.Join(unknown, ", "))
	}

	handleUsers, err := wa.HandleUsernames(ctx)
	if err != nil {
		return fmt.Errorf("main: consistency check: %w", err)
	}
	if unknown := consistency.UnknownUsernames(registry.Has, handleUsers); len(unknown) > 0 {
		logger.Warn("webauthn: user handles without credentials belong to users missing from config; harmless, no key material",
			"usernames", strings.Join(unknown, ", "))
	}

	if !wcfg.Enabled && len(credentialUsers) > 0 {
		logger.Warn("webauthn: passkeys are stored but webauthn.enabled is false; passkey login and passkey management are off",
			"users_with_passkeys", strings.Join(credentialUsers, ", "))
	}

	if wcfg.Enabled {
		foreign, err := wa.CountForeignRPIDCredentials(ctx, wcfg.RPID)
		if err != nil {
			return fmt.Errorf("main: consistency check: %w", err)
		}
		if foreign > 0 {
			logger.Warn("webauthn: stored passkeys belong to a different rp_id and will not work", "count", foreign, "rp_id", wcfg.RPID)
		}
	}
	return nil
}

// ensureDataDir creates the directory holding dbPath and sets it to 0700,
// also when it already existed with looser permissions: it holds the
// wrapped master keys and passkey credentials. A bare file name (dir ".")
// is left alone: tightening the working directory would be a surprise.
func ensureDataDir(dbPath string) error {
	dir := filepath.Dir(dbPath)
	if dir == "." {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("main: create data dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("main: chmod data dir %s: %w", dir, err)
	}
	return nil
}

// restrictFiles sets each database file to 0600. SQLite creates new files
// with 0644, and copied files may carry any mode.
func restrictFiles(paths ...string) error {
	for _, path := range paths {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("main: chmod %s: %w", path, err)
		}
	}
	return nil
}

// expiryLock returns the callback run when a user's last key-bearing
// session ends by expiry: by the reaper, and by the reap a login runs
// before it unlocks (sessions.WithLockCallback). With keys.lock_on_expiry
// false it does nothing, so expired sessions are still removed but the key
// stays unlocked. Logout locks through its own callback in internal/api
// (handleLogout), which this setting never touches.
func expiryLock(lockOnExpiry bool, lock func(username string)) func(username string) {
	if !lockOnExpiry {
		return func(string) {}
	}
	return lock
}
