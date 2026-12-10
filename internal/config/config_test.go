package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// testHash is a real bcrypt hash (MinCost keeps the tests fast), since
// validate() rejects anything that is not one.
var testHash = func() string {
	h, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		panic(err)
	}
	return string(h)
}()

// withHash fills the $HASH placeholder in a YAML fixture.
func withHash(yaml string) []byte {
	return []byte(strings.ReplaceAll(yaml, "$HASH", testHash))
}

// validConfig returns a config that passes validate(); each case in
// TestValidate_Rejects breaks exactly one rule. Built fresh on every call so
// mutations never leak between cases.
func validConfig() Config {
	c := Default()
	c.WebAuthn = WebAuthnConfig{
		Enabled:       true,
		RPID:          "example.test",
		RPDisplayName: "Miranda",
		RPOrigins:     []string{"https://example.test", "https://baby.example.test"},
	}
	c.Clients = []ClientConfig{
		{ID: "miranda", TokenEnv: "TOKEN_MIRANDA", AllowedOrigins: []string{"https://example.test"}, KeyRelease: true},
		{ID: "baby-terminal", TokenEnv: "TOKEN_BABY", AllowedOrigins: []string{"https://baby.example.test"}},
	}
	c.Users = []UserConfig{{Username: "alice", PasswordHash: testHash}}
	return c
}

func TestDefault_EnablesTLS(t *testing.T) {
	require.True(t, Default().TLS.Enabled, "passwords and master keys cross this connection")
}

// Default keeps today's strict rule (the key locks when the last
// key-bearing session expires); config.yaml.dist turns it off for
// Miranda's session-less channels.
func TestDefault_LocksKeysOnExpiry(t *testing.T) {
	require.True(t, Default().Keys.LockOnExpiry)
}

func TestValidate_AcceptsValidConfig(t *testing.T) {
	require.NoError(t, validConfig().validate())
}

func TestValidate_Rejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"empty http_addr", func(c *Config) { c.HTTPAddr = "" }, "http_addr"},
		{"tls without cert", func(c *Config) { c.TLS.CertFile = "" }, "tls.cert_file"},
		{"webauthn without rp_id", func(c *Config) { c.WebAuthn.RPID = "" }, "webauthn.rp_id"},
		{"webauthn without origins", func(c *Config) {
			c.WebAuthn.RPOrigins = nil
			c.Clients[0].AllowedOrigins = nil
			c.Clients[1].AllowedOrigins = nil
		}, "webauthn.rp_origins"},
		{"zero session ttl", func(c *Config) { c.SessionTTL = 0 }, "session_ttl"},
		{"zero reaper interval", func(c *Config) { c.SessionReaperInterval = 0 }, "session_reaper_interval"},
		{"zero rate limit", func(c *Config) { c.LoginRateLimit.MaxFailures = 0 }, "login_rate_limit"},
		{"no clients", func(c *Config) { c.Clients = nil }, "at least one client"},
		{"empty client id", func(c *Config) { c.Clients[0].ID = "" }, "empty id"},
		{"client id with colon", func(c *Config) { c.Clients[0].ID = "mir:anda" }, "must match"},
		{"client id with uppercase", func(c *Config) { c.Clients[0].ID = "Miranda" }, "must match"},
		{"client id with space", func(c *Config) { c.Clients[0].ID = "baby terminal" }, "must match"},
		{"empty token_env", func(c *Config) { c.Clients[0].TokenEnv = "" }, "token_env"},
		{"duplicate client id", func(c *Config) { c.Clients[1].ID = "miranda" }, "duplicate client id"},
		{"duplicate token_env", func(c *Config) { c.Clients[1].TokenEnv = "TOKEN_MIRANDA" }, "duplicate token_env"},
		{"origin outside rp_origins", func(c *Config) { c.Clients[1].AllowedOrigins = []string{"https://evil.test"} }, "not in webauthn.rp_origins"},
		{"no users", func(c *Config) { c.Users = nil }, "at least one user"},
		{"empty username", func(c *Config) { c.Users[0].Username = "" }, "empty username"},
		{"empty password hash", func(c *Config) { c.Users[0].PasswordHash = "" }, "password_hash"},
		{"non-bcrypt password hash", func(c *Config) { c.Users[0].PasswordHash = "x" }, "not a bcrypt hash"},
		{"template placeholder hash", func(c *Config) { c.Users[0].PasswordHash = "$2a$10$REPLACE_WITH_OUTPUT_OF_HASHPW" }, "not a bcrypt hash"},
		{"bcrypt-length hash with wrong prefix", func(c *Config) { c.Users[0].PasswordHash = "$2x$" + testHash[4:] }, "not a bcrypt hash"},
		{"duplicate username", func(c *Config) { c.Users = append(c.Users, c.Users[0]) }, "duplicate username"},
		{"empty keyring path", func(c *Config) { c.Storage.KeyringSQLitePath = "" }, "storage"},
		{"bad log level", func(c *Config) { c.Logging.Level = "loud" }, "logging.level"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mutate(&c)
			require.ErrorContains(t, c.validate(), tc.want)
		})
	}
}

func TestValidate_AllowedOriginsIgnoredWhenWebAuthnDisabled(t *testing.T) {
	c := validConfig()
	c.WebAuthn = WebAuthnConfig{}
	require.NoError(t, c.validate())
}

func TestLoad_MergesFilesOverDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, withHash(`
session_ttl: "48h"
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
    key_release: true
users:
  - username: alice
    password_hash: "$HASH"
`), 0o600))

	cfg, err := Load(filepath.Join(dir, "missing.yaml"), path)
	require.NoError(t, err)
	require.Equal(t, 48*time.Hour, cfg.SessionTTL)
	require.Equal(t, "127.0.0.1:8795", cfg.HTTPAddr)
	require.Equal(t, time.Minute, cfg.SessionReaperInterval)
	require.True(t, cfg.Clients[0].KeyRelease)
	require.False(t, cfg.WebAuthn.Enabled)
	require.False(t, cfg.Storage.RequireExisting, "require_existing defaults to false; production turns it on in config.yaml.dist")
}

func TestLoad_ReadsRequireExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, withHash(`
storage:
  require_existing: true
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
users:
  - username: alice
    password_hash: "$HASH"
`), 0o600))

	cfg, err := Load(path)
	require.NoError(t, err)
	require.True(t, cfg.Storage.RequireExisting)
	require.Equal(t, "data/keyring.db", cfg.Storage.KeyringSQLitePath, "a partial storage block keeps the other defaults")
}

func TestLoad_ReadsKeysLockOnExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, withHash(`
keys:
  lock_on_expiry: false
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
users:
  - username: alice
    password_hash: "$HASH"
`), 0o600))

	cfg, err := Load(path)
	require.NoError(t, err)
	require.False(t, cfg.Keys.LockOnExpiry)
}

func TestLoad_FailsWithoutClients(t *testing.T) {
	_, err := Load()
	require.ErrorContains(t, err, "at least one client")
}

func TestLoad_RejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, withHash(`
storage:
  require_exisitng: true
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
users:
  - username: alice
    password_hash: "$HASH"
`), 0o600))

	_, err := Load(path)
	require.ErrorContains(t, err, "require_exisitng")
	require.ErrorContains(t, err, path)
}

func TestLoad_AcceptsEmptyFile(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.yaml")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	_, err := Load(empty)
	require.ErrorContains(t, err, "at least one client", "an empty file is skipped, not a parse error")
}
