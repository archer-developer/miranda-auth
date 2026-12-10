// Package config loads miranda-auth's YAML configuration and merges it over
// built-in defaults — the same Default()/Load()/validate() pattern as every
// sibling service (see miranda-service-skeleton's internal/config).
//
// config/config.yaml.dist documents every field and is checked into git;
// real config/*.yaml files are gitignored and applied in the order
// cmd/miranda-auth's configFilePaths finds them (alphabetical), later files
// overriding earlier ones field by field. Slice fields (clients, users,
// rp_origins) are replaced wholesale by whichever file last sets them, so
// each should live in exactly one file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root of miranda-auth's configuration tree.
type Config struct {
	HTTPAddr              string          `yaml:"http_addr"`
	TLS                   TLSConfig       `yaml:"tls"`
	WebAuthn              WebAuthnConfig  `yaml:"webauthn"`
	SessionTTL            time.Duration   `yaml:"session_ttl"`
	SessionReaperInterval time.Duration   `yaml:"session_reaper_interval"`
	LoginRateLimit        RateLimitConfig `yaml:"login_rate_limit"`
	Clients               []ClientConfig  `yaml:"clients"`
	Users                 []UserConfig    `yaml:"users"`
	Keys                  KeysConfig      `yaml:"keys"`
	Storage               StorageConfig   `yaml:"storage"`
	Logging               LoggingConfig   `yaml:"logging"`
}

// TLSConfig controls the self-signed HTTPS listener. On by default:
// passwords, PRF outputs and master keys cross this connection, so plain
// HTTP is only acceptable for local experiments.
type TLSConfig struct {
	Enabled  bool     `yaml:"enabled"`
	CertFile string   `yaml:"cert_file"`
	KeyFile  string   `yaml:"key_file"`
	Hosts    []string `yaml:"hosts"`
}

// WebAuthnConfig is the passkey Relying Party. RPID must equal the rp_id
// Miranda's passkeys were registered under, or every existing passkey (and
// its PRF keyring slot) is orphaned.
type WebAuthnConfig struct {
	Enabled       bool     `yaml:"enabled"`
	RPID          string   `yaml:"rp_id"`
	RPDisplayName string   `yaml:"rp_display_name"`
	RPOrigins     []string `yaml:"rp_origins"`
}

// RateLimitConfig throttles failed password logins per (username, client),
// plus a per-client global cap — see internal/ratelimit.
type RateLimitConfig struct {
	MaxFailures        int           `yaml:"max_failures"`
	Window             time.Duration `yaml:"window"`
	PerClientGlobalMax int           `yaml:"per_client_global_max"`
}

// ClientConfig is one backend allowed to call the API. TokenEnv names the
// environment variable holding its bearer token — never the token itself.
// KeyRelease grants keyring unlock, key release and passkey management;
// clients without it (the baby terminal) can only verify identity.
type ClientConfig struct {
	ID             string   `yaml:"id"`
	TokenEnv       string   `yaml:"token_env"`
	AllowedOrigins []string `yaml:"allowed_origins"`
	KeyRelease     bool     `yaml:"key_release"`
}

// UserConfig is one household member who may log in. PasswordHash is a
// bcrypt hash produced by cmd/hashpw. The three keys match Miranda's
// users.yaml, so username, password_hash and full_name copy across as they
// are. Miranda's other per-user keys (avatar, ha_user_id, telegram_name,
// language, ...) are unknown here and the strict decoder rejects them:
// copy only these three.
type UserConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	FullName     string `yaml:"full_name,omitempty"`
}

// KeysConfig controls how long an unlocked master key stays in memory.
//
// LockOnExpiry true (the default) is the strict key-lock invariant: the key
// locks when the user's last live key-bearing session ends, by logout or by
// expiry, and GET /v1/keys needs a live key-bearing session. False keeps
// Miranda's pre-extraction behaviour for channels that have no browser
// session of their own (voice, Telegram, Home Assistant, scheduled jobs):
// expiry no longer locks the key and /v1/keys needs only the unlocked key,
// which stays unlocked until a logout ends the user's last live
// key-bearing session, or a restart. Production sets it to false
// (config.yaml.dist).
type KeysConfig struct {
	LockOnExpiry bool `yaml:"lock_on_expiry"`
}

// StorageConfig points at the two SQLite files moved from Miranda.
//
// RequireExisting makes startup fail when either file is missing instead of
// silently creating an empty database. An empty keyring.db means the next
// login mints a brand-new master key, and everything encrypted under the
// old one becomes unreadable. Production sets it to true
// (config.yaml.dist); the default stays false so tests and local
// experiments can start from nothing.
type StorageConfig struct {
	WebAuthnSQLitePath string `yaml:"webauthn_sqlite_path"`
	KeyringSQLitePath  string `yaml:"keyring_sqlite_path"`
	RequireExisting    bool   `yaml:"require_existing"`
}

// LoggingConfig controls slog verbosity, as in the skeleton.
type LoggingConfig struct {
	Level string `yaml:"level"`
}

// Default returns the built-in configuration. Clients and users have no
// sane default, so a config with neither fails validate() — the service
// is useless without them.
func Default() Config {
	return Config{
		HTTPAddr: "127.0.0.1:8795",
		TLS: TLSConfig{
			Enabled:  true,
			CertFile: "data/tls/cert.pem",
			KeyFile:  "data/tls/key.pem",
			Hosts:    []string{"127.0.0.1", "localhost"},
		},
		WebAuthn:              WebAuthnConfig{RPDisplayName: "Miranda"},
		SessionTTL:            720 * time.Hour,
		SessionReaperInterval: time.Minute,
		LoginRateLimit: RateLimitConfig{
			MaxFailures:        5,
			Window:             15 * time.Minute,
			PerClientGlobalMax: 50,
		},
		Keys: KeysConfig{LockOnExpiry: true},
		Storage: StorageConfig{
			WebAuthnSQLitePath: "data/webauthn.db",
			KeyringSQLitePath:  "data/keyring.db",
		},
		Logging: LoggingConfig{Level: "info"},
	}
}

// Load reads each YAML file in paths, in order, and merges it over
// Default(). A missing file is skipped, not an error; an unknown key is.
func Load(paths ...string) (Config, error) {
	cfg := Default()

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return cfg, fmt.Errorf("config: read %s: %w", path, err)
		}
		if err := decodeStrict(data, &cfg); err != nil {
			return cfg, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}

	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// decodeStrict unmarshals data over cfg and rejects keys Config does not
// define, so a typo (e.g. require_exisitng) fails loudly instead of being
// silently ignored. An empty file decodes to nothing and is not an error.
func decodeStrict(data []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (c Config) validate() error {
	if c.HTTPAddr == "" {
		return fmt.Errorf("config: http_addr must not be empty")
	}
	if c.TLS.Enabled && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return fmt.Errorf("config: tls.cert_file and tls.key_file are required when tls.enabled is true")
	}
	if c.WebAuthn.Enabled {
		if c.WebAuthn.RPID == "" {
			return fmt.Errorf("config: webauthn.rp_id must not be empty when webauthn.enabled is true")
		}
		if len(c.WebAuthn.RPOrigins) == 0 {
			return fmt.Errorf("config: webauthn.rp_origins must not be empty when webauthn.enabled is true")
		}
	}
	if c.SessionTTL <= 0 {
		return fmt.Errorf("config: session_ttl must be positive")
	}
	if c.SessionReaperInterval <= 0 {
		return fmt.Errorf("config: session_reaper_interval must be positive")
	}
	if c.LoginRateLimit.MaxFailures <= 0 || c.LoginRateLimit.Window <= 0 || c.LoginRateLimit.PerClientGlobalMax <= 0 {
		return fmt.Errorf("config: login_rate_limit.max_failures, window and per_client_global_max must all be positive")
	}
	if err := c.validateClients(); err != nil {
		return err
	}
	if err := c.validateUsers(); err != nil {
		return err
	}
	if c.Storage.WebAuthnSQLitePath == "" || c.Storage.KeyringSQLitePath == "" {
		return fmt.Errorf("config: storage.webauthn_sqlite_path and storage.keyring_sqlite_path must not be empty")
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: logging.level must be one of debug|info|warn|error, got %q", c.Logging.Level)
	}
	return nil
}

// clientIDPattern restricts client ids to lowercase letters, digits and
// hyphens. Ids are joined with ':' into ceremony keys
// (internal/webauthn ownedKey), so a ':' in an id could collide.
var clientIDPattern = regexp.MustCompile(`^[a-z0-9-]+$`)

func (c Config) validateClients() error {
	if len(c.Clients) == 0 {
		return fmt.Errorf("config: at least one client must be configured")
	}
	ids := make(map[string]bool, len(c.Clients))
	envs := make(map[string]bool, len(c.Clients))
	for _, cl := range c.Clients {
		if cl.ID == "" {
			return fmt.Errorf("config: a client has an empty id")
		}
		if !clientIDPattern.MatchString(cl.ID) {
			return fmt.Errorf("config: client id %q must match %s (lowercase letters, digits, hyphens)", cl.ID, clientIDPattern)
		}
		if cl.TokenEnv == "" {
			return fmt.Errorf("config: client %q has an empty token_env", cl.ID)
		}
		if ids[cl.ID] {
			return fmt.Errorf("config: duplicate client id %q", cl.ID)
		}
		if envs[cl.TokenEnv] {
			return fmt.Errorf("config: duplicate token_env %q", cl.TokenEnv)
		}
		ids[cl.ID], envs[cl.TokenEnv] = true, true

		// allowed_origins only matters for passkey ceremonies; with
		// webauthn off there is nothing to check them against.
		if !c.WebAuthn.Enabled {
			continue
		}
		for _, origin := range cl.AllowedOrigins {
			if !slices.Contains(c.WebAuthn.RPOrigins, origin) {
				return fmt.Errorf("config: client %q allowed origin %q is not in webauthn.rp_origins", cl.ID, origin)
			}
		}
	}
	return nil
}

func (c Config) validateUsers() error {
	if len(c.Users) == 0 {
		return fmt.Errorf("config: at least one user must be configured")
	}
	seen := make(map[string]bool, len(c.Users))
	for _, u := range c.Users {
		if u.Username == "" {
			return fmt.Errorf("config: a user has an empty username")
		}
		if u.PasswordHash == "" {
			return fmt.Errorf("config: user %q has an empty password_hash", u.Username)
		}
		if !isBcryptHash(u.PasswordHash) {
			return fmt.Errorf("config: user %q password_hash is not a bcrypt hash — generate one with `make hashpw && ./hashpw '<password>'`", u.Username)
		}
		if seen[u.Username] {
			return fmt.Errorf("config: duplicate username %q", u.Username)
		}
		seen[u.Username] = true
	}
	return nil
}

// bcryptHashLen is the length of every hash bcrypt produces.
const bcryptHashLen = 60

// isBcryptHash is a shape check, not a parse: a $2a$/$2b$/$2y$ prefix and
// bcrypt's fixed length. It catches the template placeholder and other
// strings that could never match a password.
func isBcryptHash(h string) bool {
	if len(h) != bcryptHashLen {
		return false
	}
	return strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") || strings.HasPrefix(h, "$2y$")
}
