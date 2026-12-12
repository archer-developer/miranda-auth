> **ARCHIVED (2026-12-12).** Moved from `miranda-baby-terminal/docs/plans/`. Plan A executed: miranda-auth built from the skeleton and deployed (master `abc9bb7` at cutover). Decisions extracted to [ADR 001](../../adr/001-central-credential-and-key-authority.md), [ADR 002](../../adr/002-key-lifecycle-and-lock-invariant.md), [ADR 003](../../adr/003-login-rate-limiting.md). Execution records below remain authoritative; relative links in the body are historical.

# miranda-auth Service Implementation Plan (Plan A)

> **Spec:** docs/plans/2026-12-09-miranda-auth-extraction-plan.md (§1–§5.1; this plan covers Phase 1 and its deploy script)
> **PRD:** docs/prd/index.md
> **For agents:** Use team-dev (parallel) or sdd (sequential) to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Follow the `tdd` skill: red, green, refactor.

**Goal:** Build `miranda-auth`, a standalone Go service that owns passwords, passkeys, the keyring and login sessions for Miranda and the baby terminal. Clients reach it over a per-client static bearer token.

**Architecture:**
- **Layout:** a new repo built from `miranda-service-skeleton`: plain `net/http`, manual wiring in `main.go`, `systemd --user` deploy.
- **Ported from Miranda:** `internal/keyring` and `internal/webauthn`, copied with only an import-path rewrite plus small additive methods.
- **Ported from miranda-diary:** `internal/tlscert` and `internal/secret`.
- **New code:**
  - a session store that records the owning client and a "key-bearing" flag (the key-lock invariant);
  - a per-(username, client) login rate limiter;
  - a startup consistency check;
  - the JSON HTTP API in `internal/api`.

**Tech Stack:**
- Go 1.25;
- `github.com/go-webauthn/webauthn` v0.17.4;
- `modernc.org/sqlite` v1.54.0;
- `golang.org/x/crypto` v0.54.0 (bcrypt, argon2);
- `gopkg.in/yaml.v3`;
- `testify`;
- `github.com/descope/virtualwebauthn` (tests).

**Out of this plan (follow-up plans):**
- **Plan B:** Miranda behind interfaces (extraction plan Phase 2).
- **Plan C:** Miranda's remote client, the cutover and cleanup (Phases 3–5).
- **Baby terminal:** its own plan, from `docs/plans/2026-12-09-baby-terminal-spec.md`.

**Repository:** every path below is relative to the new repo `/Users/alexandersamusevich/localhost/home-assistant/miranda-auth` (a sibling of `miranda`). Sibling repos are reached with relative paths (`../miranda`, `../miranda-diary`, `../miranda-service-skeleton`); every command runs from the repo root.

**Commit trailer:** every commit message ends with:
```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
```

---

## Contract (transposed from the extraction plan)

The extraction plan has no `[ ]` checklist, so this is the implicit contract (Plan A scope only):

- **A-1** [LOGIC] Config is loaded with skeleton semantics (defaults → `config/*.yaml` merge → `validate()`), with every §4.1 field and the §4.1 validation rules.
- **A-2** [LOGIC] Each client authenticates with its own bearer token (constant-time compare; an empty token is rejected at startup; duplicate token values are rejected).
- **A-3** [LOGIC] Per-client permissions: only `key_release` clients may unlock keys, read keys or manage passkeys.
- **A-4** [API] `POST /v1/login/password` verifies bcrypt. For `key_release` clients it also unlocks the keyring (best-effort, as Miranda does); the session is key-bearing iff the key is in the cache afterwards. The response carries `session_token`, `expires_at`, `key_bearing` and `user`.
- **A-5** [API] `POST /v1/webauthn/login/begin|finish`: discoverable login. Begin has no body; the ceremony is bound to the client that began it (`INVALID_CEREMONY` otherwise). The browser's origin must be in the client's `allowed_origins`. PRF, read from inside the assertion, unlocks the key only for `key_release` clients; for others it is ignored with a warning.
- **A-6** [API] `POST /v1/sessions/introspect` returns `active:false` for unknown, expired, logged-out or other-client sessions, and `user`, `expires_at`, `key_bearing` for live ones.
- **A-7** [API] `POST /v1/logout` is idempotent and locks the key only when the user's last live key-bearing session ends.
- **A-8** [LOGIC] Expired sessions are reaped every `session_reaper_interval`; the key is locked when the last key-bearing session expires. Unlock+create, destroy+lock and reap+lock are atomic per user.
- **A-9** [API] Passkey management (register, PRF probe, list, delete) is restricted to `key_release` clients, scoped to the session's user (user isolation).
- **A-10** [API] `GET /v1/keys/{username}` → `{key_hex}`, or `409 KEY_LOCKED` unless the user has a live key-bearing session and the key is unlocked; `key_release` clients only.
- **A-11** [API] `GET /v1/info` → `{webauthn_enabled}`; `GET /v1/users` → users without hashes; `GET /healthz` is unauthenticated and returns no detail.
- **A-12** [LOGIC] The login rate limit is per (username, client), counting only configured usernames, plus a per-client global cap counting every failure; failures through one client never block another. Attempts are reserved atomically. A blocked login gets `429 RATE_LIMITED` with `Retry-After`.
- **A-13** [LOGIC] Startup consistency check: fatal if keyring slots or passkey credentials reference users missing from config; warn on handle-only rows for unknown users and on passkeys stored under a different `rp_id`.
- **A-14** [LOGIC] Secrets (passwords, session tokens, keys, client tokens) are never logged; request bodies are never logged.
- **A-15** [LOGIC] TLS is on by default with a self-signed certificate (`tlscert`).
- **A-16** [LOGIC] `cmd/hashpw` produces bcrypt hashes for `users[].password_hash`.
- **A-17** [LOGIC] Repo conventions: `config.yaml.dist`, `.env.example`, Makefile (`check`), README, CLAUDE.md, gitignored real config.
- **A-18** [LOGIC] `scripts/deploy.sh` in the family shape, with a restart warning and confirmation (extraction plan §4.5, §5.1), and a guard against deploying onto missing databases.
- **A-19** [LOGIC] No master key is ever stranded by this service: deleting a passkey whose slot is the user's last slot returns `409 LAST_KEY_SLOT`; with `storage.require_existing` a missing database file stops startup.
- **A-20** [LOGIC] Passkey ceremony state is swept after its TTL, keyed without raw session tokens, and bound to the calling client.

---

## File Structure

| File | Action | Responsibility |
|------|--------|---------------|
| `go.mod`, `go.sum` | Create | Module `github.com/archer-developer/miranda-auth` |
| `.gitignore`, `.golangci.yml`, `.env.example` | Create | Repo hygiene; lint config copied from the skeleton |
| `config/config.yaml.dist` | Create | Documented config template (placeholders only) |
| `Makefile` | Create | build, hashpw, run, fmt, lint, test, check, tools, deploy |
| `README.md`, `CLAUDE.md` | Create | Operator and agent docs |
| `scripts/deploy.sh` | Create | Cross-compile, `systemd --user` unit, database guard, health check |
| `scripts/smoke.sh` | Create | Local end-to-end smoke run in a temp dir |
| `internal/envfile/envfile.go` (+ test) | Copy | From the skeleton |
| `internal/tlscert/tlscert.go` (+ test) | Copy | From miranda-diary |
| `internal/secret/secret.go` | Copy + modify | From miranda-diary, plus `UnmarshalJSON` |
| `internal/secret/secret_test.go` | Create | Redaction and decode tests |
| `internal/config/config.go`, `config_test.go` | Create | Config tree, defaults, validation |
| `internal/users/users.go`, `users_test.go` | Create | Config-driven registry, bcrypt verify, `HashPassword` |
| `cmd/hashpw/main.go` | Create | Password hash CLI |
| `internal/keyring/*` | Copy | From Miranda (import path rewritten) |
| `internal/keyring/usernames.go`, `usernames_test.go` | Create | `Store.Usernames` for the consistency check |
| `internal/keyring/slots.go`, `slots_test.go` | Create | `HasPasskeySlot`, `CountSlots` (last-slot guard) |
| `internal/webauthn/*` | Copy | From Miranda (import path rewritten) |
| `internal/webauthn/inventory.go`, `inventory_test.go` | Create | `Store.CredentialUsernames`, `Store.HandleUsernames`, `Store.CountForeignRPIDCredentials` |
| `internal/webauthn/origin.go`, `origin_test.go` | Create | `AssertionOrigin`, `AttestationOrigin` |
| `internal/webauthn/ceremony_owned.go`, `ceremony_owned_test.go` | Create | Ceremony sweeper, client-bound discoverable login, `ErrCeremonyNotFound` |
| `internal/sessions/sessions.go`, `sessions_test.go` | Create | Client-bound, key-bearing session store; atomic per-user unlock/lock; reaper |
| `internal/ratelimit/ratelimit.go`, `ratelimit_test.go` | Create | Reserve-then-commit failure limiter with a sweeper |
| `internal/consistency/consistency.go`, `consistency_test.go` | Create | Unknown-username detection |
| `internal/api/server.go` | Create | Mux (each of T10–T14 registers its own routes), client auth, request log, JSON helpers, info/users |
| `internal/api/login.go` | Create | Password and passkey login, session issue |
| `internal/api/sessions.go` | Create | Introspect, logout |
| `internal/api/passkeys.go` | Create | Register, probe, list, delete |
| `internal/api/keys.go` | Create | Key release |
| `internal/api/helpers_test.go` | Create | Shared test environment |
| `internal/api/server_test.go`, `login_test.go`, `sessions_test.go`, `passkeys_test.go`, `keys_test.go` | Create | API tests |
| `cmd/miranda-auth/main.go` | Create | Bootstrap, config, logger, serve |
| `cmd/miranda-auth/wiring.go`, `wiring_test.go` | Create | `resolveClients`, `checkStorageFiles`, `checkStores` |
| `cmd/miranda-auth/main_test.go` | Copy | Skeleton's `configFilePaths` tests |

**Dependencies (blockedBy):**
- T2, T3, T5, T7, T8 and T9 need T1.
- T4 needs T3.
- T6 needs T4.
- T10 needs T2, T4, T5, T6, T7 and T8.
- T11 needs T10. T12 needs T11. T13 needs T12. T14 needs T13. These four are a **chain**, not parallel: they share `internal/api/server.go` (each registers its own routes in `routes()`), `login.go`, `passkeys.go` and the test helpers.
- T15 needs T9 and T14.
- T16 needs T15.
- T17 needs T15.
- T18 needs all.

**Parallel-safe after T1:** T2, T3, T5, T7, T8 and T9. They touch disjoint packages, and none of them edits `go.mod`/`go.sum`: T1 pins every dependency up front and nothing runs `go mod tidy` before T15.

---

### Task 1: Scaffold the repository

**Files:**
- Create: `go.mod`, `go.sum`, `.gitignore`, `.golangci.yml`, `data/.gitkeep`, `logs/.gitkeep`

**Dependencies:** none

**Prerequisite:** `goimports` and `golangci-lint` v2 are on `PATH`. If not, install them once (the Makefile's `tools` target, created in T16, runs the same commands):

```bash
go install golang.org/x/tools/cmd/goimports@latest
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
```

- [ ] **Step 1: Create the repo and module**

The versions are Miranda's exact ones (`../miranda/go.mod`), so the ported keyring and webauthn code builds against what it is tested with. `go get` writes them into `go.mod` and records their checksums in `go.sum`. **Do not run `go mod tidy` before Task 15:** until code imports a module, tidy would drop its pin, and parallel tasks would then each rewrite `go.mod`.

```bash
mkdir -p /Users/alexandersamusevich/localhost/home-assistant/miranda-auth
cd /Users/alexandersamusevich/localhost/home-assistant/miranda-auth
git init -b main
go mod init github.com/archer-developer/miranda-auth
go mod edit -go=1.25.14
mkdir -p cmd/miranda-auth cmd/hashpw config data logs scripts internal
touch data/.gitkeep logs/.gitkeep
go get github.com/go-webauthn/webauthn@v0.17.4 github.com/descope/virtualwebauthn@v1.0.5 \
  golang.org/x/crypto@v0.54.0 modernc.org/sqlite@v1.54.0 \
  github.com/stretchr/testify@v1.11.1 gopkg.in/yaml.v3@v3.0.1
go mod download
```

- [ ] **Step 2: Write `.golangci.yml`**

The skeleton's config, plus Miranda's errcheck exclusions for deferred closes. Without them `defer rows.Close()` (keyring, webauthn inventory) and the ported `tlscert.go`'s `defer f.Close()` fail `make check`.

```yaml
version: "2"

linters:
  default: none
  enable:
    - errcheck
    - govet
    - ineffassign
    - staticcheck
    - unused
  settings:
    errcheck:
      # Closing a response body / rows / file in a defer after the resource
      # already did its job is a standard Go idiom; the close error (if any)
      # carries nothing actionable at that point. Same list as Miranda's.
      exclude-functions:
        - (io.Closer).Close
        - (net/http.ResponseWriter).Write
        - (*database/sql.Rows).Close
        - (io/fs.File).Close
        - (*os.File).Close
```

- [ ] **Step 3: Write `.gitignore`**

```gitignore
.env
.idea
dist/
data/*
!data/.gitkeep
logs/*
!logs/.gitkeep
bin/
/miranda-auth
/hashpw

# Real config files are environment-specific and may carry deployment
# details; only the documented, generic config.yaml.dist template is
# checked in. This pattern matches "*.yaml" exactly, so it does not
# ignore config.yaml.dist itself.
config/*.yaml
```

- [ ] **Step 4: Verify**

Run: `cat go.mod && golangci-lint config verify && git status --short`
Expected: `module github.com/archer-developer/miranda-auth`, `go 1.25.14`, the six direct `require` lines at the versions above (plus `// indirect` lines), no error from `config verify`, and untracked `.gitignore .golangci.yml data/ go.mod go.sum logs/`.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum .gitignore .golangci.yml data/.gitkeep logs/.gitkeep
git commit -m "Scaffold miranda-auth from the service skeleton" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: Port envfile, tlscert and secret; add `secret.String.UnmarshalJSON`

**Files:**
- Copy: `internal/envfile/envfile.go`, `internal/envfile/envfile_test.go` (skeleton)
- Copy: `internal/tlscert/tlscert.go`, `internal/tlscert/tlscert_test.go` (miranda-diary)
- Copy + modify: `internal/secret/secret.go` (miranda-diary)
- Test: `internal/secret/secret_test.go`

**Dependencies:** Task 1

- [ ] **Step 1: Copy the packages**

```bash
mkdir -p internal/envfile internal/tlscert internal/secret
cp ../miranda-service-skeleton/internal/envfile/envfile.go ../miranda-service-skeleton/internal/envfile/envfile_test.go internal/envfile/
cp ../miranda-diary/internal/tlscert/tlscert.go ../miranda-diary/internal/tlscert/tlscert_test.go internal/tlscert/
cp ../miranda-diary/internal/secret/secret.go internal/secret/
grep -rn "archer-developer" internal/envfile internal/tlscert internal/secret || echo "no module imports"
```

Expected: `no module imports`.

- [ ] **Step 2: Write the failing test** at `internal/secret/secret_test.go`

```go
package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestString_RedactsEverywhere(t *testing.T) {
	s := New("hunter2")

	require.Equal(t, "hunter2", s.Value())
	require.Equal(t, "[REDACTED]", s.String())
	require.Equal(t, "[REDACTED]", fmt.Sprintf("%v", s))

	encoded, err := json.Marshal(s)
	require.NoError(t, err)
	require.Equal(t, `"[REDACTED]"`, string(encoded))

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("login", "password", s)
	require.NotContains(t, buf.String(), "hunter2")
}

func TestString_UnmarshalJSON(t *testing.T) {
	var req struct {
		Password String `json:"password"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"password":"hunter2"}`), &req))
	require.Equal(t, "hunter2", req.Password.Value())

	require.Error(t, json.Unmarshal([]byte(`{"password":42}`), &req))
}
```

- [ ] **Step 3: Run the test and verify it fails**

Run: `go test ./internal/secret/ -race`
Expected: FAIL. `TestString_UnmarshalJSON` fails because `String` has no `UnmarshalJSON`, so `req.Password.Value()` is `""`.

- [ ] **Step 4: Implement.** Append to `internal/secret/secret.go`, and add `"encoding/json"` and `"fmt"` to its import block:

```go
// UnmarshalJSON lets a String be decoded straight out of a JSON request
// body (miranda-auth's password and session_token fields), so the raw value
// is wrapped before any code could log the decoded request struct.
func (s *String) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("secret: decode string: %w", err)
	}
	s.value = raw
	return nil
}
```

- [ ] **Step 5: Run all copied and new tests, then lint**

Run: `go test ./internal/envfile/ ./internal/tlscert/ ./internal/secret/ -race && golangci-lint run ./internal/envfile/... ./internal/tlscert/... ./internal/secret/...`
Expected: `ok` for all three packages, then `0 issues.` (`tlscert.go`'s `defer f.Close()` is covered by the `(*os.File).Close` exclusion from Task 1).

- [ ] **Step 6: Commit**

```bash
git add internal/envfile internal/tlscert internal/secret
git commit -m "Port envfile, tlscert and secret; decode secrets from JSON" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: Config

**Files:**
- Create: `internal/config/config.go`
- Test: `internal/config/config_test.go`

**Dependencies:** Task 1

- [ ] **Step 1: Write the failing test** at `internal/config/config_test.go`

```go
package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
	c.Users = []UserConfig{{Username: "alice", PasswordHash: "$2a$10$x"}}
	return c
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
		{"empty token_env", func(c *Config) { c.Clients[0].TokenEnv = "" }, "token_env"},
		{"duplicate client id", func(c *Config) { c.Clients[1].ID = "miranda" }, "duplicate client id"},
		{"duplicate token_env", func(c *Config) { c.Clients[1].TokenEnv = "TOKEN_MIRANDA" }, "duplicate token_env"},
		{"origin outside rp_origins", func(c *Config) { c.Clients[1].AllowedOrigins = []string{"https://evil.test"} }, "not in webauthn.rp_origins"},
		{"no users", func(c *Config) { c.Users = nil }, "at least one user"},
		{"empty username", func(c *Config) { c.Users[0].Username = "" }, "empty username"},
		{"empty password hash", func(c *Config) { c.Users[0].PasswordHash = "" }, "password_hash"},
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
	require.NoError(t, os.WriteFile(path, []byte(`
session_ttl: "48h"
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
    key_release: true
users:
  - username: alice
    password_hash: "$2a$10$x"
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
	require.NoError(t, os.WriteFile(path, []byte(`
storage:
  require_existing: true
clients:
  - id: miranda
    token_env: TOKEN_MIRANDA
users:
  - username: alice
    password_hash: "$2a$10$x"
`), 0o600))

	cfg, err := Load(path)
	require.NoError(t, err)
	require.True(t, cfg.Storage.RequireExisting)
	require.Equal(t, "data/keyring.db", cfg.Storage.KeyringSQLitePath, "a partial storage block keeps the other defaults")
}

func TestLoad_FailsWithoutClients(t *testing.T) {
	_, err := Load()
	require.ErrorContains(t, err, "at least one client")
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/config/ -race`
Expected: FAIL to build: `undefined: Default`, `undefined: Config`, …

- [ ] **Step 3: Implement** `internal/config/config.go`

```go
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
	"fmt"
	"os"
	"slices"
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
// bcrypt hash produced by cmd/hashpw. full_name keeps Miranda's users.yaml
// key name so entries can be copied across unchanged.
type UserConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	FullName     string `yaml:"full_name,omitempty"`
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
		Storage: StorageConfig{
			WebAuthnSQLitePath: "data/webauthn.db",
			KeyringSQLitePath:  "data/keyring.db",
		},
		Logging: LoggingConfig{Level: "info"},
	}
}

// Load reads each YAML file in paths, in order, and merges it over
// Default(). A missing file is skipped, not an error.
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
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}

	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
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
		if seen[u.Username] {
			return fmt.Errorf("config: duplicate username %q", u.Username)
		}
		seen[u.Username] = true
	}
	return nil
}
```

- [ ] **Step 4: Run the test and verify it passes**

Run: `go test ./internal/config/ -race -v`
Expected: PASS. All `TestValidate_Rejects/*` subtests, `TestLoad_MergesFilesOverDefaults`, `TestLoad_ReadsRequireExisting` and `TestLoad_FailsWithoutClients` pass.

- [ ] **Step 5: Commit**

```bash
git add internal/config
git commit -m "Add config with clients, users, webauthn and rate-limit validation" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: Users registry and `hashpw`

**Files:**
- Create: `internal/users/users.go`, `cmd/hashpw/main.go`
- Test: `internal/users/users_test.go`

**Dependencies:** Task 3

- [ ] **Step 1: Write the failing test** at `internal/users/users_test.go`

```go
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
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/users/ -race`
Expected: FAIL to build: `undefined: NewRegistry`, `undefined: User`, `undefined: HashPassword`.

- [ ] **Step 3: Implement** `internal/users/users.go`

```go
// Package users is miranda-auth's config-driven identity registry: who may
// log in, with which bcrypt password hash. Ported from Miranda's
// internal/users, keeping only the authentication part — Miranda keeps its
// own registry for HA/Telegram/language mappings (extraction plan §3).
//
// User and Registry keep Miranda's field and method names (Username,
// DisplayName, Get) so the ported internal/webauthn package compiles against
// this one with only an import-path change.
package users

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sync"

	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
)

// User is one configured household member.
type User struct {
	Username     string
	PasswordHash string
	FullName     string
}

// DisplayName is the full name, falling back to the bare username.
func (u User) DisplayName() string {
	if u.FullName != "" {
		return u.FullName
	}
	return u.Username
}

// Registry is the immutable set of configured users, keyed by username.
type Registry struct {
	byUsername map[string]User
}

// NewRegistry builds a Registry, rejecting empty or duplicate usernames.
// config.validate() already enforces the same rules for real config; this
// keeps the package safe to construct directly (tests, cmd/hashpw).
func NewRegistry(configs []config.UserConfig) (*Registry, error) {
	r := &Registry{byUsername: make(map[string]User, len(configs))}
	for _, c := range configs {
		if c.Username == "" {
			return nil, fmt.Errorf("users: a configured user has an empty username")
		}
		if _, exists := r.byUsername[c.Username]; exists {
			return nil, fmt.Errorf("users: duplicate username %q in config", c.Username)
		}
		r.byUsername[c.Username] = User{Username: c.Username, PasswordHash: c.PasswordHash, FullName: c.FullName}
	}
	return r, nil
}

// Get returns the user named username, if configured.
func (r *Registry) Get(username string) (User, bool) {
	u, ok := r.byUsername[username]
	return u, ok
}

// Has reports whether username is configured — the predicate the startup
// consistency check (internal/consistency) runs stored usernames through.
func (r *Registry) Has(username string) bool {
	_, ok := r.byUsername[username]
	return ok
}

// All returns every user, sorted by username.
func (r *Registry) All() []User {
	return slices.SortedFunc(maps.Values(r.byUsername), func(a, b User) int {
		return cmp.Compare(a.Username, b.Username)
	})
}

// Authenticate checks password against username's bcrypt hash.
func (r *Registry) Authenticate(username, password string) (User, bool) {
	u, ok := r.byUsername[username]
	if !ok || u.PasswordHash == "" {
		// Spend the same bcrypt work for an unknown user as for a known one,
		// so response timing doesn't reveal which usernames exist.
		_ = bcrypt.CompareHashAndPassword(dummyHash(), []byte(password))
		return User{}, false
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return User{}, false
	}
	return u, true
}

// dummyHash is a valid bcrypt hash at the default cost, computed once, used
// only to equalize Authenticate's timing for unknown usernames.
var dummyHash = sync.OnceValue(func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("miranda-auth timing equalizer"), bcrypt.DefaultCost)
	if err != nil {
		// Only possible for inputs over 72 bytes, which this constant isn't.
		panic(fmt.Sprintf("users: generate dummy hash: %v", err))
	}
	return h
})

// HashPassword returns a bcrypt hash of password at the default cost, for
// users[].password_hash (see cmd/hashpw).
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("users: hash password: %w", err)
	}
	return string(hash), nil
}
```

- [ ] **Step 4: Create** `cmd/hashpw/main.go`

```go
// Command hashpw prints a bcrypt hash of its argument, for pasting into
// config/*.yaml's users[].password_hash. Ported from Miranda's cmd/hashpw.
package main

import (
	"fmt"
	"os"

	"github.com/archer-developer/miranda-auth/internal/users"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: hashpw <password>")
		os.Exit(1)
	}

	hash, err := users.HashPassword(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hashpw:", err)
		os.Exit(1)
	}
	fmt.Println(hash)
}
```

- [ ] **Step 5: Run tests and the CLI**

Run: `go test ./internal/users/ -race && go run ./cmd/hashpw s3cret`
Expected: `ok …/internal/users`, then a line starting with `$2a$10$`.

- [ ] **Step 6: Commit**

```bash
git add internal/users cmd/hashpw
git commit -m "Add users registry with bcrypt verify and hashpw" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: Port keyring; add slot inventory

**Files:**
- Copy: `internal/keyring/{cache,crypto,service,store}.go` and their `_test.go` files, plus `CLAUDE.md` (Miranda)
- Create: `internal/keyring/usernames.go`, `internal/keyring/slots.go`
- Test: `internal/keyring/usernames_test.go`, `internal/keyring/slots_test.go`

**Dependencies:** Task 1

**Why the slot queries:** passkey deletion (Task 14) refuses to remove a user's last keyring slot, because a user with zero slots gets a brand-new master key at the next login and loses everything encrypted under the old one. That check needs `HasPasskeySlot` and `CountSlots`.

- [ ] **Step 1: Copy and rewrite imports**

```bash
mkdir -p internal/keyring
cp ../miranda/internal/keyring/*.go ../miranda/internal/keyring/CLAUDE.md internal/keyring/
sed -i '' 's#github.com/archer-developer/miranda/internal/#github.com/archer-developer/miranda-auth/internal/#g' internal/keyring/*.go
go test ./internal/keyring/ -race
```

Expected: `ok …/internal/keyring` (the ported tests pass unchanged).

- [ ] **Step 2: Write the failing tests**

`internal/keyring/usernames_test.go`:

```go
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
```

`internal/keyring/slots_test.go`:

```go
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
```

- [ ] **Step 3: Run the tests and verify they fail**

Run: `go test ./internal/keyring/ -race -run 'TestUsernames|TestHasPasskeySlot|TestCountSlots'`
Expected: FAIL to build: `s.Usernames undefined`, `svc.HasPasskeySlot undefined`, `svc.CountSlots undefined`.

- [ ] **Step 4: Implement** `internal/keyring/usernames.go`

```go
package keyring

import (
	"context"
	"fmt"
)

// Usernames returns every distinct username that owns at least one slot,
// sorted. Used by miranda-auth's startup consistency check
// (cmd/miranda-auth checkStores): wrapped keys are AAD-bound to the
// username, so a slot whose owner is missing from config is a stranded key.
func (s *Store) Usernames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT username FROM keyring_slots ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("keyring: list usernames: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("keyring: scan username: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("keyring: list usernames: %w", err)
	}
	return names, nil
}
```

- [ ] **Step 5: Implement** `internal/keyring/slots.go`

```go
package keyring

import (
	"context"
)

// HasPasskeySlot reports whether username's key is wrapped under
// credentialID's PRF output.
func (svc *Service) HasPasskeySlot(ctx context.Context, username string, credentialID []byte) (bool, error) {
	_, ok, err := svc.store.GetSlot(ctx, username, SlotTypeWebAuthn, slotRefForCredential(credentialID))
	return ok, err
}

// CountSlots returns how many slots of any type username has. Passkey
// deletion refuses to remove the last one: zero slots means the next
// unlock mints a new master key.
func (svc *Service) CountSlots(ctx context.Context, username string) (int, error) {
	return svc.store.CountSlots(ctx, username)
}
```

- [ ] **Step 6: Run the tests and lint**

Run: `go test ./internal/keyring/ -race && golangci-lint run ./internal/keyring/...`
Expected: `ok …/internal/keyring`, then `0 issues.`

- [ ] **Step 7: Commit**

```bash
git add internal/keyring
git commit -m "Port keyring from Miranda; add slot inventory" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: Port webauthn; add inventory, origin and ceremony helpers

**Files:**
- Copy: `internal/webauthn/{adapter,ceremony,service,store}.go` and their `_test.go` files, plus `CLAUDE.md` (Miranda)
- Create: `internal/webauthn/inventory.go`, `internal/webauthn/origin.go`, `internal/webauthn/ceremony_owned.go`
- Test: `internal/webauthn/inventory_test.go`, `internal/webauthn/origin_test.go`, `internal/webauthn/ceremony_owned_test.go`

**Why the ceremony helpers:** Miranda's `CeremonyStore` drops an entry only when `Take` reads it, so abandoned ceremonies stay in memory forever; and a login ceremony begun through one client could be finished through another. `ceremony_owned.go` adds a sweeper, and a discoverable-login variant whose ceremony is bound to the client that began it. Registration and probe ceremonies are keyed by the API (Task 13) with the client id and a SHA-256 of the session token, never the raw token.

**Dependencies:** Task 4 (the ported code imports `internal/users` and `internal/config`)

- [ ] **Step 1: Copy and rewrite imports**

```bash
mkdir -p internal/webauthn
cp ../miranda/internal/webauthn/*.go ../miranda/internal/webauthn/CLAUDE.md internal/webauthn/
sed -i '' 's#github.com/archer-developer/miranda/internal/#github.com/archer-developer/miranda-auth/internal/#g' internal/webauthn/*.go
go test ./internal/webauthn/ -race
```

Expected: `ok …/internal/webauthn`. The ported tests build `users.NewRegistry([]config.UserConfig{{Username, PasswordHash, FullName}})`, which matches Tasks 3–4.

- [ ] **Step 2: Write the failing tests**

`internal/webauthn/inventory_test.go`:

```go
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
```

`internal/webauthn/origin_test.go`:

```go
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
```

`internal/webauthn/ceremony_owned_test.go`:

```go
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
```

`registerVirtualPasskey` (from the ported `service_test.go`) returns the authenticator and credential by value.

- [ ] **Step 3: Run the tests and verify they fail**

Run: `go test ./internal/webauthn/ -race -run 'Usernames|Foreign|Origin'`
Expected: FAIL to build: `s.CredentialUsernames undefined`, `s.HandleUsernames undefined`, `undefined: AssertionOrigin`, `undefined: AttestationOrigin`, `c.Sweep undefined`, `svc.BeginDiscoverableLoginFor undefined`.

Then also run `go test ./internal/webauthn/ -race -run 'Ceremony|DiscoverableLoginFor'` after Step 5b; until then it fails to build the same way.

- [ ] **Step 4: Implement** `internal/webauthn/inventory.go`

```go
package webauthn

import (
	"context"
	"fmt"
)

// CredentialUsernames returns every distinct username owning at least one
// credential under any rpid, sorted. A credential whose owner is missing
// from config is a stranded passkey: miranda-auth's startup consistency
// check treats it as fatal (see keyring.Store.Usernames).
func (s *Store) CredentialUsernames(ctx context.Context) ([]string, error) {
	return s.listUsernames(ctx, `SELECT DISTINCT username FROM webauthn_credentials ORDER BY username`)
}

// HandleUsernames returns every distinct username with a user handle row,
// sorted. A handle alone (a registration that was started but never
// finished, or a removed user's leftovers) holds no key material, so the
// consistency check only warns about unknown names here.
func (s *Store) HandleUsernames(ctx context.Context) ([]string, error) {
	return s.listUsernames(ctx, `SELECT DISTINCT username FROM webauthn_users ORDER BY username`)
}

func (s *Store) listUsernames(ctx context.Context, query string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("webauthn: list usernames: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("webauthn: scan username: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("webauthn: list usernames: %w", err)
	}
	return names, nil
}

// CountForeignRPIDCredentials returns how many stored credentials belong to
// an rpid other than rpid — passkeys a changed webauthn.rp_id has
// orphaned. Startup logs a warning when this is non-zero.
func (s *Store) CountForeignRPIDCredentials(ctx context.Context, rpid string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials WHERE rpid <> ?`, rpid).Scan(&n); err != nil {
		return 0, fmt.Errorf("webauthn: count foreign-rpid credentials: %w", err)
	}
	return n, nil
}
```

- [ ] **Step 5: Implement** `internal/webauthn/origin.go`

```go
package webauthn

import (
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
)

// AssertionOrigin returns the origin the browser recorded in a login or key
// probe response's clientDataJSON. go-webauthn already checks it against
// the relying party's rp_origins; miranda-auth additionally restricts each
// client to its own allowed_origins (extraction plan §4.2), so a backend
// can only complete ceremonies that ran on its own site.
func AssertionOrigin(body []byte) (string, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return "", fmt.Errorf("webauthn: parse assertion: %w", err)
	}
	return parsed.Response.CollectedClientData.Origin, nil
}

// AttestationOrigin is AssertionOrigin for a registration response.
func AttestationOrigin(body []byte) (string, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return "", fmt.Errorf("webauthn: parse attestation: %w", err)
	}
	return parsed.Response.CollectedClientData.Origin, nil
}
```

- [ ] **Step 5b: Implement** `internal/webauthn/ceremony_owned.go`

```go
package webauthn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

// ErrCeremonyNotFound means a ceremony id is unknown, expired, already
// used, or was begun by a different owner (client). The API maps it to
// 401 INVALID_CEREMONY.
var ErrCeremonyNotFound = errors.New("webauthn: ceremony expired, not found or owned by another client")

// Sweep drops every expired entry. Take only removes entries that are
// read, so without a sweeper abandoned ceremonies would stay forever.
func (c *CeremonyStore) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for key, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, key)
		}
	}
}

// RunSweeper calls Sweep every interval until ctx is done. Run it in its
// own goroutine.
func (c *CeremonyStore) RunSweeper(ctx context.Context, interval time.Duration) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			c.Sweep()
		}
	}
}

// Len is the number of stored entries, live or expired.
func (c *CeremonyStore) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// has reports whether key holds an unexpired entry, without consuming it.
func (c *CeremonyStore) has(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return ok && !time.Now().After(e.expiresAt)
}

// BeginDiscoverableLoginFor is BeginDiscoverableLogin with the ceremony
// bound to owner (the calling client's id): only
// FinishDiscoverableLoginFor with the same owner can complete it. The
// returned ceremony id is what the client echoes back.
func (s *Service) BeginDiscoverableLoginFor(ctx context.Context, owner string) (*protocol.CredentialAssertion, string, error) {
	assertion, ceremonyID, err := s.BeginDiscoverableLogin(ctx)
	if err != nil {
		return nil, "", err
	}
	data, ok := s.ceremony.Take(ceremonyID)
	if !ok {
		return nil, "", fmt.Errorf("webauthn: login ceremony vanished right after begin")
	}
	s.ceremony.Put(ownedKey(owner, ceremonyID), data)
	return assertion, ceremonyID, nil
}

// FinishDiscoverableLoginFor finishes a ceremony begun by
// BeginDiscoverableLoginFor with the same owner. A wrong owner gets
// ErrCeremonyNotFound and does not consume the ceremony.
func (s *Service) FinishDiscoverableLoginFor(ctx context.Context, owner, ceremonyID string, body []byte) (username string, credentialID, prfOutput []byte, err error) {
	key := ownedKey(owner, ceremonyID)
	if ceremonyID == "" || !s.ceremony.has(key) {
		return "", nil, nil, ErrCeremonyNotFound
	}
	return s.FinishDiscoverableLogin(ctx, key, body)
}

func ownedKey(owner, ceremonyID string) string {
	return "login:" + owner + ":" + ceremonyID
}
```

- [ ] **Step 6: Run the tests and lint**

Run: `go test ./internal/webauthn/ -race && golangci-lint run ./internal/webauthn/...`
Expected: `ok …/internal/webauthn`, then `0 issues.`

- [ ] **Step 7: Commit**

```bash
git add internal/webauthn
git commit -m "Port webauthn from Miranda; add inventory, origin and owned-ceremony helpers" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: Session store with the key-lock invariant and reaper

**Files:**
- Create: `internal/sessions/sessions.go`
- Test: `internal/sessions/sessions_test.go`

**Dependencies:** Task 1

**Atomicity.** The key-lock invariant ("a user's key is unlocked iff they have at least one live key-bearing session") spans two stores: this one and the keyring cache. A login that unlocks and then inserts a session, racing a logout that deletes the last session and then locks, can leave a key-bearing session with a locked key, or an unlocked key with no session. So the store runs the keyring calls itself, inside a **per-username** critical section: `CreateWithUnlock` calls `tryUnlock` and inserts the session under the user's lock; `Destroy` and `Reap` call `onLastKeyBearing` under the same lock. The lock is per user, not global, because `tryUnlock` runs Argon2id (about a second) and must not serialize every user's login.

Lock order is always the per-user mutex first, then `mu` (the map lock). Code never takes a per-user mutex while holding `mu`.

- [ ] **Step 1: Write the failing test** at `internal/sessions/sessions_test.go`

```go
package sessions

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is a settable clock; tests advance it in the same goroutine
// that calls the store, so there is no data race.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newClockedStore(ttl time.Duration) (*Store, *fakeClock) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return NewWithClock(ttl, clock.Now), clock
}

// fakeKeyring stands in for keyring.Service: one "unlocked" flag per user.
type fakeKeyring struct {
	mu       sync.Mutex
	unlocked map[string]bool
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{unlocked: make(map[string]bool)} }

func (k *fakeKeyring) unlock(username string) func() bool {
	return func() bool {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.unlocked[username] = true
		return true
	}
}

func (k *fakeKeyring) lock(username string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unlocked[username] = false
}

func (k *fakeKeyring) isUnlocked(username string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.unlocked[username]
}

func TestCreateGet_RoundTrip(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, created, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.True(t, created.KeyBearing)
	require.True(t, kr.isUnlocked("alice"))

	sess, ok := s.Get(token, "miranda")
	require.True(t, ok)
	require.Equal(t, created, sess)
	require.Equal(t, Session{Username: "alice", Client: "miranda", KeyBearing: true, ExpiresAt: created.ExpiresAt}, sess)
}

func TestCreateWithUnlock_NilOrFailedUnlockIsNotKeyBearing(t *testing.T) {
	s, _ := newClockedStore(time.Hour)

	_, verifyOnly, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)
	require.False(t, verifyOnly.KeyBearing)

	_, failed, err := s.CreateWithUnlock("alice", "miranda", func() bool { return false })
	require.NoError(t, err)
	require.False(t, failed.KeyBearing)
	require.False(t, s.HasKeyBearing("alice"))
}

func TestGet_RejectsOtherClientUnknownAndEmpty(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	token, _, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)

	_, ok := s.Get(token, "miranda")
	require.False(t, ok, "a session is only valid for the client that created it")
	_, ok = s.Get("unknown", "baby-terminal")
	require.False(t, ok)
	_, ok = s.Get("", "baby-terminal")
	require.False(t, ok)
}

func TestGet_ExpiredIsInactive(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	token, _, err := s.CreateWithUnlock("alice", "miranda", nil)
	require.NoError(t, err)

	clock.now = clock.now.Add(time.Hour)
	_, ok := s.Get(token, "miranda")
	require.False(t, ok)
}

func TestHasKeyBearing_IgnoresExpiredSessions(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	require.True(t, s.HasKeyBearing("alice"))

	clock.now = clock.now.Add(time.Hour)
	require.False(t, s.HasKeyBearing("alice"), "an expired session must not keep the key releasable until the reaper runs")
}

func TestDestroy_LocksOnlyOnLastKeyBearingSession(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	first, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	second, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	username, found := s.Destroy(first, "miranda", kr.lock)
	require.Equal(t, "alice", username)
	require.True(t, found)
	require.True(t, kr.isUnlocked("alice"), "another key-bearing session is still live")

	_, found = s.Destroy(second, "miranda", kr.lock)
	require.True(t, found)
	require.False(t, kr.isUnlocked("alice"))
}

func TestDestroy_NonKeyBearingNeverLocks(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	terminal, _, err := s.CreateWithUnlock("alice", "baby-terminal", nil)
	require.NoError(t, err)

	_, found := s.Destroy(terminal, "baby-terminal", kr.lock)
	require.True(t, found)
	require.True(t, kr.isUnlocked("alice"))
}

func TestDestroy_AfterExpiryBeforeReapStillLocks(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(2 * time.Hour) // expired, reaper has not run yet
	_, found := s.Destroy(token, "miranda", kr.lock)
	require.True(t, found)
	require.False(t, kr.isUnlocked("alice"), "logging out an expired session still locks the key")
}

func TestDestroy_OtherClientAndUnknownAreNoops(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	token, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	username, found := s.Destroy(token, "baby-terminal", kr.lock)
	require.Empty(t, username)
	require.False(t, found)
	_, ok := s.Get(token, "miranda")
	require.True(t, ok, "another client must not be able to end this session")
	require.True(t, kr.isUnlocked("alice"))

	_, found = s.Destroy("unknown", "miranda", kr.lock)
	require.False(t, found)
}

func TestReap_LocksUsersWhoseLastKeyBearingSessionExpired(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	_, _, err = s.CreateWithUnlock("bob", "baby-terminal", nil)
	require.NoError(t, err)

	clock.now = clock.now.Add(2 * time.Hour)
	var locked []string
	s.Reap(func(u string) { locked = append(locked, u) })
	require.Equal(t, []string{"alice"}, locked)

	locked = nil
	s.Reap(func(u string) { locked = append(locked, u) })
	require.Empty(t, locked, "reaped sessions are gone")
}

func TestReap_KeepsKeyWhileAnotherKeyBearingSessionLives(t *testing.T) {
	s, clock := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)
	clock.now = clock.now.Add(30 * time.Minute)
	later, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	clock.now = clock.now.Add(45 * time.Minute) // first expired, second still live
	s.Reap(kr.lock)
	require.True(t, kr.isUnlocked("alice"))
	_, ok := s.Get(later, "miranda")
	require.True(t, ok)
}

func TestRunReaper_LocksExpiredKeyBearingUser(t *testing.T) {
	s := New(10 * time.Millisecond)
	kr := newFakeKeyring()
	_, _, err := s.CreateWithUnlock("alice", "miranda", kr.unlock("alice"))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	locked := make(chan string, 1)
	go s.RunReaper(ctx, 5*time.Millisecond, func(u string) { locked <- u })

	select {
	case u := <-locked:
		require.Equal(t, "alice", u)
	case <-time.After(2 * time.Second):
		t.Fatal("reaper did not lock the expired key-bearing user")
	}
}

// TestKeyLockInvariant_UnderConcurrentLoginLogout hammers one user with
// concurrent logins and logouts. Each unlock and lock is slowed down so a
// non-atomic implementation (unlock, then insert; delete, then lock)
// interleaves badly. At the end the key must be unlocked exactly when a
// live key-bearing session exists. Run with -race.
func TestKeyLockInvariant_UnderConcurrentLoginLogout(t *testing.T) {
	s, _ := newClockedStore(time.Hour)
	kr := newFakeKeyring()
	slowUnlock := func() bool {
		time.Sleep(time.Millisecond)
		return kr.unlock("alice")()
	}
	slowLock := func(u string) {
		time.Sleep(time.Millisecond)
		kr.lock(u)
	}

	const workers = 16
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			// assert, not require: FailNow must not run outside the test goroutine.
			for range 20 {
				token, _, err := s.CreateWithUnlock("alice", "miranda", slowUnlock)
				assert.NoError(t, err)
				s.Destroy(token, "miranda", slowLock)
			}
			if i%2 == 0 { // half the workers leave one session behind
				_, _, err := s.CreateWithUnlock("alice", "miranda", slowUnlock)
				assert.NoError(t, err)
			}
		})
	}
	wg.Wait()

	require.True(t, s.HasKeyBearing("alice"))
	require.Equal(t, s.HasKeyBearing("alice"), kr.isUnlocked("alice"))

	// Log every remaining session out through the reaper path too.
	s2, clock := newClockedStore(time.Hour)
	_, _, err := s2.CreateWithUnlock("bob", "miranda", kr.unlock("bob"))
	require.NoError(t, err)
	clock.now = clock.now.Add(2 * time.Hour)
	s2.Reap(kr.lock)
	require.False(t, kr.isUnlocked("bob"))
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/sessions/ -race`
Expected: FAIL to build: `undefined: NewWithClock`, `undefined: Session`, …

- [ ] **Step 3: Implement** `internal/sessions/sessions.go`

```go
// Package sessions is miranda-auth's in-memory login session store. Unlike
// Miranda's original internal/session, every session records which client
// created it (a session is only valid for that client) and whether it is
// "key-bearing": created by a login that left the user's master key
// unlocked. The key-lock invariant (extraction plan §4.3) is built on that
// flag: a user's key stays unlocked iff at least one live key-bearing
// session exists.
//
// The store keeps the invariant atomic by running the keyring calls itself
// (tryUnlock on create, onLastKeyBearing on destroy and reap) inside a
// per-username critical section. Lock order: the user's mutex, then mu.
//
// Tokens are stored only as SHA-256 hashes. Nothing is persisted: a restart
// logs everyone out, as Miranda does today (extraction plan §4.5).
package sessions

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

const tokenBytes = 32

// Session is one live login.
type Session struct {
	Username   string
	Client     string
	KeyBearing bool
	ExpiresAt  time.Time
}

// Store maps hashed session tokens to sessions.
type Store struct {
	mu        sync.Mutex
	sessions  map[[sha256.Size]byte]Session
	userLocks map[string]*sync.Mutex
	ttl       time.Duration
	now       func() time.Time
}

// New creates a Store whose sessions expire ttl after creation.
func New(ttl time.Duration) *Store {
	return NewWithClock(ttl, time.Now)
}

// NewWithClock is New with an injectable clock, for expiry tests.
func NewWithClock(ttl time.Duration, now func() time.Time) *Store {
	return &Store{
		sessions:  make(map[[sha256.Size]byte]Session),
		userLocks: make(map[string]*sync.Mutex),
		ttl:       ttl,
		now:       now,
	}
}

// CreateWithUnlock starts a session for an already-authenticated user and
// returns its token (shown to the client once, never stored in clear).
//
// tryUnlock is nil for verify-only clients. Otherwise it attempts the
// keyring unlock and reports whether the key is unlocked afterwards; that
// answer becomes the session's KeyBearing flag. It runs under the user's
// lock, so no logout or reap for the same user can interleave between the
// unlock and the insert.
func (s *Store) CreateWithUnlock(username, client string, tryUnlock func() bool) (string, Session, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", Session{}, fmt.Errorf("sessions: generate token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)

	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()

	keyBearing := tryUnlock != nil && tryUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	sess := Session{Username: username, Client: client, KeyBearing: keyBearing, ExpiresAt: s.now().Add(s.ttl)}
	s.sessions[hashToken(token)] = sess
	return token, sess, nil
}

// Get returns token's live session, only if client created it. Expired
// sessions read as inactive but stay in the map until Reap or Destroy
// removes them.
func (s *Store) Get(token, client string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[hashToken(token)]
	if !ok || sess.Client != client || !s.now().Before(sess.ExpiresAt) {
		return Session{}, false
	}
	return sess, true
}

// HasKeyBearing reports whether username has a live (unexpired)
// key-bearing session. Key release checks it, so a key cannot be released
// between a session's expiry and the next reaper run.
func (s *Store) HasKeyBearing(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasLiveKeyBearingLocked(username, s.now())
}

// WithUserLock runs fn under username's lock, so fn cannot interleave with
// a login, logout or reap for that user. Passkey deletion uses it to
// count keyring slots and delete one atomically.
func (s *Store) WithUserLock(username string, fn func() error) error {
	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()
	return fn()
}

// Destroy ends token's session if client created it (logout), expired or
// not. found is false for an unknown token or another client's session.
// If it was the user's last live key-bearing session, onLastKeyBearing
// runs under the user's lock before Destroy returns.
func (s *Store) Destroy(token, client string, onLastKeyBearing func(username string)) (username string, found bool) {
	h := hashToken(token)

	s.mu.Lock()
	sess, ok := s.sessions[h]
	s.mu.Unlock()
	if !ok || sess.Client != client {
		return "", false
	}

	userLock := s.userLock(sess.Username)
	userLock.Lock()
	defer userLock.Unlock()

	s.mu.Lock()
	// Re-read under the user's lock: a concurrent Destroy or Reap may have
	// removed it in between.
	sess, ok = s.sessions[h]
	if !ok {
		s.mu.Unlock()
		return "", false
	}
	delete(s.sessions, h)
	lastKeyBearing := sess.KeyBearing && !s.hasLiveKeyBearingLocked(sess.Username, s.now())
	s.mu.Unlock()

	if lastKeyBearing {
		onLastKeyBearing(sess.Username)
	}
	return sess.Username, true
}

// Reap removes every expired session. For each user whose last
// key-bearing session just expired, onLastKeyBearing runs under that
// user's lock.
func (s *Store) Reap(onLastKeyBearing func(username string)) {
	s.mu.Lock()
	now := s.now()
	affected := make(map[string]bool)
	for _, sess := range s.sessions {
		if !now.Before(sess.ExpiresAt) {
			affected[sess.Username] = true
		}
	}
	s.mu.Unlock()

	for _, username := range slices.Sorted(maps.Keys(affected)) {
		s.reapUser(username, onLastKeyBearing)
	}
}

func (s *Store) reapUser(username string, onLastKeyBearing func(username string)) {
	userLock := s.userLock(username)
	userLock.Lock()
	defer userLock.Unlock()

	s.mu.Lock()
	now := s.now()
	expiredKeyBearing := false
	for h, sess := range s.sessions {
		if sess.Username != username || now.Before(sess.ExpiresAt) {
			continue
		}
		delete(s.sessions, h)
		expiredKeyBearing = expiredKeyBearing || sess.KeyBearing
	}
	lastKeyBearing := expiredKeyBearing && !s.hasLiveKeyBearingLocked(username, now)
	s.mu.Unlock()

	if lastKeyBearing {
		onLastKeyBearing(username)
	}
}

// RunReaper calls Reap every interval until ctx is done. Run it in its own
// goroutine.
func (s *Store) RunReaper(ctx context.Context, interval time.Duration, onLastKeyBearing func(username string)) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			s.Reap(onLastKeyBearing)
		}
	}
}

// userLock returns username's mutex, creating it on first use. Usernames
// reach the store only after authentication, so the map is bounded by the
// configured users.
func (s *Store) userLock(username string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.userLocks[username]
	if !ok {
		l = &sync.Mutex{}
		s.userLocks[username] = l
	}
	return l
}

func (s *Store) hasLiveKeyBearingLocked(username string, now time.Time) bool {
	for _, sess := range s.sessions {
		if sess.KeyBearing && sess.Username == username && now.Before(sess.ExpiresAt) {
			return true
		}
	}
	return false
}

func hashToken(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}
```

- [ ] **Step 4: Run the test and verify it passes**

Run: `go test ./internal/sessions/ -race -count=5 -v`
Expected: PASS for all thirteen tests on every run, with no `DATA RACE` report.

- [ ] **Step 5: Commit**

```bash
git add internal/sessions
git commit -m "Add client-bound sessions with an atomic key-lock invariant" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 8: Login rate limiter

**Files:**
- Create: `internal/ratelimit/ratelimit.go`
- Test: `internal/ratelimit/ratelimit_test.go`

**Dependencies:** Task 1

**Reserve, then commit.** A check-then-record limiter lets N parallel wrong guesses all pass the check before any failure is recorded. So `Allow` **reserves** an in-flight attempt atomically: in-flight attempts count against the limit like failures. `Fail` turns the reservation into a recorded failure, and `Succeed` releases it and clears the pair's failures. Every `Allow` that returns true must be followed by exactly one `Fail` or `Succeed`.

**What counts where:**
- Per (username, client): only failures for **configured** usernames (`Fail(…, knownUser=true)`). Typos and sprayed unknown names never lock a real user out.
- Per client: every failure, known user or not. This cap stops one client from spraying usernames.

- [ ] **Step 1: Write the failing test** at `internal/ratelimit/ratelimit_test.go`

```go
package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newLimiter(maxFailures, perClientMax int) (*Limiter, *fakeClock) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return NewWithClock(maxFailures, 15*time.Minute, perClientMax, clock.Now), clock
}

// failN runs n allowed-then-failed attempts.
func failN(t *testing.T, l *Limiter, n int, username, client string, known bool) {
	t.Helper()
	for range n {
		_, ok := l.Allow(username, client)
		require.True(t, ok)
		l.Fail(username, client, known)
	}
}

func TestAllow_BlocksAfterMaxFailures(t *testing.T) {
	l, _ := newLimiter(3, 100)
	failN(t, l, 3, "alice", "baby-terminal", true)

	retryAfter, ok := l.Allow("alice", "baby-terminal")
	require.False(t, ok)
	require.Equal(t, 15*time.Minute, retryAfter, "the oldest failure leaves the window in 15 minutes")
}

func TestAllow_FailuresThroughOneClientNeverBlockAnother(t *testing.T) {
	l, _ := newLimiter(3, 100)
	failN(t, l, 3, "alice", "baby-terminal", true)

	_, ok := l.Allow("alice", "baby-terminal")
	require.False(t, ok)
	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestFail_UnknownUserCountsOnlyTowardsClientCap(t *testing.T) {
	l, _ := newLimiter(2, 100)
	failN(t, l, 5, "ghost", "miranda", false)

	_, ok := l.Allow("ghost", "miranda")
	require.True(t, ok, "unknown usernames have no per-user counter")
	l.Succeed("ghost", "miranda")
}

func TestAllow_WindowExpires(t *testing.T) {
	l, clock := newLimiter(2, 100)
	failN(t, l, 2, "alice", "miranda", true)
	_, ok := l.Allow("alice", "miranda")
	require.False(t, ok)

	clock.now = clock.now.Add(16 * time.Minute)
	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestSucceed_ClearsThatUsersFailures(t *testing.T) {
	l, _ := newLimiter(2, 100)
	failN(t, l, 1, "alice", "miranda", true)
	_, ok := l.Allow("alice", "miranda")
	require.True(t, ok)
	l.Succeed("alice", "miranda")
	failN(t, l, 1, "alice", "miranda", true)

	_, ok = l.Allow("alice", "miranda")
	require.True(t, ok)
}

func TestAllow_PerClientGlobalCap(t *testing.T) {
	l, _ := newLimiter(10, 3)
	failN(t, l, 1, "u1", "baby-terminal", false)
	failN(t, l, 1, "u2", "baby-terminal", true)
	failN(t, l, 1, "u3", "baby-terminal", false)

	_, ok := l.Allow("u4", "baby-terminal")
	require.False(t, ok, "spraying many usernames hits the per-client cap")
	_, ok = l.Allow("u4", "miranda")
	require.True(t, ok)
}

func TestAllow_ReservesInFlightAttempts(t *testing.T) {
	l, _ := newLimiter(3, 100)

	const attempts = 20
	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	release := make(chan struct{})
	for range attempts {
		wg.Go(func() {
			<-start
			if _, ok := l.Allow("alice", "miranda"); ok {
				allowed.Add(1)
				<-release // a slow bcrypt check: everyone is in flight at once
				l.Fail("alice", "miranda", true)
			}
		})
	}
	close(start)
	require.Eventually(t, func() bool { return allowed.Load() == 3 }, time.Second, time.Millisecond)
	close(release)
	wg.Wait()

	require.Equal(t, int32(3), allowed.Load(), "parallel guesses must not exceed max_failures")
	_, ok := l.Allow("alice", "miranda")
	require.False(t, ok)
}

func TestSweep_DropsExpiredEntries(t *testing.T) {
	l, clock := newLimiter(5, 100)
	failN(t, l, 1, "alice", "miranda", true)
	require.Equal(t, 1, l.trackedKeys())

	clock.now = clock.now.Add(16 * time.Minute)
	l.Sweep()
	require.Equal(t, 0, l.trackedKeys())
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/ratelimit/ -race`
Expected: FAIL to build: `undefined: NewWithClock`, `undefined: Limiter`.

- [ ] **Step 3: Implement** `internal/ratelimit/ratelimit.go`

```go
// Package ratelimit throttles failed password logins per (username, client)
// plus a per-client global cap. Keying per client means a brute-force
// through one backend (e.g. the baby terminal) can never lock the owner out
// of another (Miranda) — extraction plan §2. The global cap stops one
// client from spraying many usernames.
//
// Allow reserves an in-flight attempt, so parallel requests cannot all pass
// the check before any failure is recorded; Fail or Succeed settles it.
package ratelimit

import (
	"context"
	"slices"
	"sync"
	"time"
)

// inFlightRetry is the Retry-After hint when only in-flight attempts (not
// recorded failures) fill the budget: they settle within a bcrypt check.
const inFlightRetry = time.Second

type key struct{ username, client string }

// Limiter counts failures in a sliding window.
type Limiter struct {
	mu             sync.Mutex
	maxFailures    int
	window         time.Duration
	perClientMax   int
	now            func() time.Time
	byUser         map[key][]time.Time
	byClient       map[string][]time.Time
	pendingUser    map[key]int
	pendingClients map[string]int
}

// New creates a Limiter that blocks a (username, client) pair after
// maxFailures failures within window, and a whole client after
// perClientMax failures within window.
func New(maxFailures int, window time.Duration, perClientMax int) *Limiter {
	return NewWithClock(maxFailures, window, perClientMax, time.Now)
}

// NewWithClock is New with an injectable clock, for tests.
func NewWithClock(maxFailures int, window time.Duration, perClientMax int, now func() time.Time) *Limiter {
	return &Limiter{
		maxFailures:    maxFailures,
		window:         window,
		perClientMax:   perClientMax,
		now:            now,
		byUser:         make(map[key][]time.Time),
		byClient:       make(map[string][]time.Time),
		pendingUser:    make(map[key]int),
		pendingClients: make(map[string]int),
	}
}

// Allow reserves a login attempt for username through client. When it
// returns false, retryAfter says how long until an attempt can succeed.
// When it returns true, the caller must call Fail or Succeed exactly once.
func (l *Limiter) Allow(username, client string) (retryAfter time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)
	k := key{username, client}
	userFailures := l.pruneUser(k, cutoff)
	clientFailures := l.pruneClient(client, cutoff)

	if retry, blocked := l.blocked(userFailures, l.pendingUser[k], l.maxFailures, now); blocked {
		return retry, false
	}
	if retry, blocked := l.blocked(clientFailures, l.pendingClients[client], l.perClientMax, now); blocked {
		return retry, false
	}
	l.pendingUser[k]++
	l.pendingClients[client]++
	return 0, true
}

// Fail settles a reserved attempt as a failure. knownUser is whether
// username is configured: only then does it count towards the per-user
// limit. It always counts towards the per-client cap.
func (l *Limiter) Fail(username, client string, knownUser bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	k := key{username, client}
	l.release(k)
	if knownUser {
		l.byUser[k] = append(l.byUser[k], now)
	}
	l.byClient[client] = append(l.byClient[client], now)
}

// Succeed settles a reserved attempt as a success and clears the pair's
// failures. The per-client count is left alone: a success doesn't excuse
// other usernames' failures through the same client.
func (l *Limiter) Succeed(username, client string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	k := key{username, client}
	l.release(k)
	delete(l.byUser, k)
}

// Sweep drops every failure older than the window and every empty entry,
// so memory stays bounded by recent activity.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := l.now().Add(-l.window)
	for k := range l.byUser {
		l.pruneUser(k, cutoff)
	}
	for client := range l.byClient {
		l.pruneClient(client, cutoff)
	}
}

// RunSweeper calls Sweep every interval until ctx is done. Run it in its
// own goroutine.
func (l *Limiter) RunSweeper(ctx context.Context, interval time.Duration) {
	tick := time.Tick(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			l.Sweep()
		}
	}
}

// trackedKeys is the number of (username, client) failure lists, for tests.
func (l *Limiter) trackedKeys() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byUser)
}

// blocked reports whether failures plus in-flight attempts reach limit,
// and if so how long until the oldest failure leaves the window.
func (l *Limiter) blocked(failures []time.Time, pending, limit int, now time.Time) (time.Duration, bool) {
	if len(failures)+pending < limit {
		return 0, false
	}
	if len(failures) == 0 {
		return inFlightRetry, true
	}
	return failures[0].Add(l.window).Sub(now), true
}

func (l *Limiter) release(k key) {
	if l.pendingUser[k] <= 1 {
		delete(l.pendingUser, k)
	} else {
		l.pendingUser[k]--
	}
	if l.pendingClients[k.client] <= 1 {
		delete(l.pendingClients, k.client)
	} else {
		l.pendingClients[k.client]--
	}
}

func (l *Limiter) pruneUser(k key, cutoff time.Time) []time.Time {
	kept := pruneBefore(l.byUser[k], cutoff)
	if len(kept) == 0 {
		delete(l.byUser, k)
		return nil
	}
	l.byUser[k] = kept
	return kept
}

func (l *Limiter) pruneClient(client string, cutoff time.Time) []time.Time {
	kept := pruneBefore(l.byClient[client], cutoff)
	if len(kept) == 0 {
		delete(l.byClient, client)
		return nil
	}
	l.byClient[client] = kept
	return kept
}

// pruneBefore drops timestamps at or before cutoff; ts is in append
// (chronological) order.
func pruneBefore(ts []time.Time, cutoff time.Time) []time.Time {
	i := slices.IndexFunc(ts, func(t time.Time) bool { return t.After(cutoff) })
	if i < 0 {
		return nil
	}
	return ts[i:]
}
```

- [ ] **Step 4: Run the test and verify it passes**

Run: `go test ./internal/ratelimit/ -race -count=5 -v`
Expected: PASS for all eight tests on every run.

- [ ] **Step 5: Commit**

```bash
git add internal/ratelimit
git commit -m "Add reserve-then-commit login rate limiter with sweeping" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 9: Consistency check helper

**Files:**
- Create: `internal/consistency/consistency.go`
- Test: `internal/consistency/consistency_test.go`

**Dependencies:** Task 1

- [ ] **Step 1: Write the failing test** at `internal/consistency/consistency_test.go`

```go
package consistency

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnknownUsernames_SortedDistinctAcrossLists(t *testing.T) {
	known := func(name string) bool { return name == "alice" || name == "bob" }

	got := UnknownUsernames(known,
		[]string{"alice", "ghost", "zed"},
		[]string{"ghost", "bob"},
	)
	require.Equal(t, []string{"ghost", "zed"}, got)
}

func TestUnknownUsernames_NoneUnknown(t *testing.T) {
	require.Empty(t, UnknownUsernames(func(string) bool { return true }, []string{"alice"}))
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/consistency/ -race`
Expected: FAIL to build: `undefined: UnknownUsernames`.

- [ ] **Step 3: Implement** `internal/consistency/consistency.go`

```go
// Package consistency backs miranda-auth's startup check that the moved
// webauthn.db and keyring.db only reference configured users (extraction
// plan §4.1). Wrapped master keys are AAD-bound to the username, so a
// stored username missing from config means a stranded key — refusing to
// start beats discovering it later as a silent login failure.
package consistency

import (
	"maps"
	"slices"
)

// UnknownUsernames returns the sorted, de-duplicated names across stored
// for which known returns false.
func UnknownUsernames(known func(string) bool, stored ...[]string) []string {
	unknown := make(map[string]bool)
	for _, list := range stored {
		for _, name := range list {
			if !known(name) {
				unknown[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(unknown))
}
```

- [ ] **Step 4: Run the test and verify it passes**

Run: `go test ./internal/consistency/ -race`
Expected: `ok …/internal/consistency`.

- [ ] **Step 5: Commit**

```bash
git add internal/consistency
git commit -m "Add unknown-username detection for the startup check" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 10: API core: client auth, request log, JSON helpers, info, users

**Files:**
- Create: `internal/api/server.go`
- Test: `internal/api/helpers_test.go`, `internal/api/server_test.go`

**Dependencies:** Tasks 2, 4, 5, 6, 7, 8

- [ ] **Step 1: Write the shared test helpers** at `internal/api/helpers_test.go`

```go
package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

const (
	testRPID       = "auth.example.test"
	mirandaOrigin  = "https://auth.example.test"
	terminalOrigin = "https://baby.auth.example.test"
	mirandaToken   = "miranda-client-token"
	terminalToken  = "terminal-client-token"
	testPassword   = "correct horse battery"
)

type testEnv struct {
	handler  http.Handler
	sessions *sessions.Store
	keyring  *keyring.Service
	krStore  *keyring.Store
	waStore  *webauthn.Store
}

// newTestEnv builds the API over real SQLite stores in a temp dir, with
// users alice and bob (same password), a key-release "miranda" client and
// a verify-only "baby-terminal" client. opts may replace any dependency.
func newTestEnv(t *testing.T, opts ...func(*Deps)) *testEnv {
	t.Helper()

	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	require.NoError(t, err)
	registry, err := users.NewRegistry([]config.UserConfig{
		{Username: "alice", PasswordHash: string(hash), FullName: "Alice"},
		{Username: "bob", PasswordHash: string(hash)},
	})
	require.NoError(t, err)

	dir := t.TempDir()
	krStore, err := keyring.Open(filepath.Join(dir, "keyring.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = krStore.Close() })
	waStore, err := webauthn.Open(filepath.Join(dir, "webauthn.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = waStore.Close() })

	wa, err := webauthn.NewService(testRPID, "Test", []string{mirandaOrigin, terminalOrigin},
		waStore, webauthn.NewCeremonyStore(time.Minute), registry)
	require.NoError(t, err)

	deps := Deps{
		Clients: []Client{
			{ID: "miranda", Token: mirandaToken, AllowedOrigins: []string{mirandaOrigin}, KeyRelease: true},
			{ID: "baby-terminal", Token: terminalToken, AllowedOrigins: []string{terminalOrigin}},
		},
		Users:    registry,
		Sessions: sessions.New(time.Hour),
		Keyring:  keyring.NewService(krStore, keyring.NewCache()),
		WebAuthn: wa,
		Limiter:  ratelimit.New(3, time.Minute, 10),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, opt := range opts {
		opt(&deps)
	}
	return &testEnv{handler: New(deps), sessions: deps.Sessions, keyring: deps.Keyring, krStore: krStore, waStore: waStore}
}

// call sends a request as the client owning token ("" sends no
// Authorization header); body, when non-nil, is JSON-encoded.
func (e *testEnv) call(t *testing.T, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader = http.NoBody
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v), rec.Body.String())
	return v
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[errorBody](t, rec).Error.Code
}

// passwordLogin logs username in through the client owning token and
// returns the session token.
func (e *testEnv) passwordLogin(t *testing.T, token, username string) string {
	t.Helper()
	rec := e.call(t, token, http.MethodPost, "/v1/login/password",
		map[string]string{"username": username, "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decode[sessionResponse](t, rec).SessionToken
}

// registerPasskey registers a virtual passkey for alice through the API as
// the miranda client. session must be a live miranda session for alice.
func (e *testEnv) registerPasskey(t *testing.T, session string) (*virtualwebauthn.Authenticator, *virtualwebauthn.Credential) {
	t.Helper()
	return e.registerPasskeyFor(t, "alice", session)
}

// registerPasskeyFor is registerPasskey for any user; session must be a
// live miranda session for username.
func (e *testEnv) registerPasskeyFor(t *testing.T, username, session string) (*virtualwebauthn.Authenticator, *virtualwebauthn.Credential) {
	t.Helper()
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)

	handle, ok, err := e.waStore.UserHandle(t.Context(), testRPID, username)
	require.NoError(t, err)
	require.True(t, ok)

	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: mirandaOrigin}
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: handle})
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	response := virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *options)

	rec = e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/finish", map[string]any{
		"session_token": session,
		"credential":    json.RawMessage(response),
		"nickname":      "phone",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	authenticator.AddCredential(credential)
	return &authenticator, &credential
}

// passkeyLogin runs a discoverable login through the client owning token,
// with the browser reporting origin.
func (e *testEnv) passkeyLogin(t *testing.T, token, origin string, authenticator *virtualwebauthn.Authenticator, credential *virtualwebauthn.Credential) *httptest.ResponseRecorder {
	t.Helper()
	rec := e.call(t, token, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)

	credential.Counter++ // a real authenticator increments on every use
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: origin}
	response := virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)

	return e.call(t, token, http.MethodPost, "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(response),
	})
}

func (e *testEnv) listCredentials(t *testing.T, session string) []webauthn.CredentialInfo {
	t.Helper()
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/list",
		map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decode[struct {
		Credentials []webauthn.CredentialInfo `json:"credentials"`
	}](t, rec).Credentials
}
```

The helpers call endpoints over HTTP, so they compile before Tasks 11–14 register those routes; a call to a route that isn't registered yet just gets a 404.

- [ ] **Step 2: Write the failing test** at `internal/api/server_test.go`

```go
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHealthz_UnauthenticatedAndTerse(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, "", http.MethodGet, "/healthz", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "ok\n", rec.Body.String())
}

func TestClientAuth_RejectsMissingAndWrongToken(t *testing.T) {
	e := newTestEnv(t)

	rec := e.call(t, "", http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "UNAUTHORIZED_CLIENT", errorCode(t, rec))

	rec = e.call(t, "not-a-client", http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "UNAUTHORIZED_CLIENT", errorCode(t, rec))
}

func TestInfo_ReportsWebAuthn(t *testing.T) {
	enabled := newTestEnv(t).call(t, terminalToken, http.MethodGet, "/v1/info", nil)
	require.Equal(t, http.StatusOK, enabled.Code)
	require.JSONEq(t, `{"webauthn_enabled":true}`, enabled.Body.String())

	disabled := newTestEnv(t, func(d *Deps) { d.WebAuthn = nil }).
		call(t, terminalToken, http.MethodGet, "/v1/info", nil)
	require.JSONEq(t, `{"webauthn_enabled":false}`, disabled.Body.String())
}

func TestUsers_ListsWithoutHashes(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodGet, "/v1/users", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"users":[{"username":"alice","full_name":"Alice"},{"username":"bob"}]}`, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "$2a$")
}

func TestDecodeJSON_RejectsUnknownFieldsAndOversizedBodies(t *testing.T) {
	decodeBody := func(body string) (*httptest.ResponseRecorder, bool) {
		var dst struct {
			Username string `json:"username"`
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		return rec, decodeJSON(rec, req, &dst)
	}

	rec, ok := decodeBody(`{"username":"alice"}`)
	require.True(t, ok)
	require.Equal(t, http.StatusOK, rec.Code, "nothing written on success")

	rec, ok = decodeBody(`{"username":"alice","extra":"x"}`)
	require.False(t, ok)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "BAD_REQUEST", errorCode(t, rec))

	rec, ok = decodeBody(`{"username":"` + strings.Repeat("a", maxBodyBytes) + `"}`)
	require.False(t, ok)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
```

- [ ] **Step 3: Run the test and verify it fails**

Run: `go test ./internal/api/ -race -run 'Healthz|ClientAuth|Info|Users|Decode'`
Expected: FAIL to build: `undefined: Deps`, `undefined: New`, `undefined: Client`, `undefined: errorBody`, …

- [ ] **Step 4: Implement** `internal/api/server.go`

```go
// Package api is miranda-auth's HTTP JSON API (extraction plan §4.2).
// Every /v1/* call is authenticated by a per-client static bearer token;
// clients are trusted backends (Miranda, the baby terminal) that relay raw
// browser payloads — this package verifies every password and passkey
// proof itself and never accepts a backend's claim that a user logged in.
//
// Request bodies are never logged; password and session_token fields are
// decoded straight into secret.String so they can't leak into a log line.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

// maxBodyBytes bounds every request body. A WebAuthn response is a few KB.
const maxBodyBytes = 64 << 10

// Client is one configured backend with its resolved bearer token.
type Client struct {
	ID             string
	Token          string
	AllowedOrigins []string
	KeyRelease     bool
}

// Deps are the API's collaborators, wired in cmd/miranda-auth.
type Deps struct {
	Clients  []Client
	Users    *users.Registry
	Sessions *sessions.Store
	Keyring  *keyring.Service
	WebAuthn *webauthn.Service // nil when webauthn.enabled is false
	Limiter  *ratelimit.Limiter
	Logger   *slog.Logger
}

type server struct {
	Deps
}

// New builds the top-level handler: unauthenticated GET /healthz and the
// client-authenticated /v1/* API.
func New(d Deps) http.Handler {
	s := &server{Deps: d}

	v1 := http.NewServeMux()
	v1.HandleFunc("GET /v1/info", s.handleInfo)
	v1.HandleFunc("GET /v1/users", s.handleUsers)
	// Routes added by later tasks go here, below this line.

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("/v1/", s.authenticateClient(s.logRequests(v1)))
	return mux
}

type clientKey struct{}

func clientFrom(r *http.Request) Client {
	c, _ := r.Context().Value(clientKey{}).(Client)
	return c
}

// authenticateClient resolves the calling client from its bearer token.
func (s *server) authenticateClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || presented == "" {
			s.Logger.Warn("client auth failed", "reason", "missing token", "path", r.URL.Path, "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED_CLIENT", "missing or malformed Authorization header")
			return
		}

		var matched *Client
		for i := range s.Clients {
			// Compare against every client without stopping early, so timing
			// doesn't reveal which client's token was matched.
			if subtle.ConstantTimeCompare([]byte(presented), []byte(s.Clients[i].Token)) == 1 {
				matched = &s.Clients[i]
			}
		}
		if matched == nil {
			s.Logger.Warn("client auth failed", "reason", "unknown token", "path", r.URL.Path, "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED_CLIENT", "invalid client token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, *matched)))
	})
}

// requireKeyRelease limits an endpoint to clients with key_release.
func (s *server) requireKeyRelease(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !clientFrom(r).KeyRelease {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "this client may not use this endpoint")
			return
		}
		next(w, r)
	})
}

type logFieldsKey struct{}

// logFields lets a handler name the user a request concerns, so the one
// request log line carries it without handlers logging bodies.
type logFields struct {
	username string
}

// noteUser records the username for the request log line. Call it only
// with an identity the server has verified (a successful login, a live
// session, a configured user), never with the raw username field of a
// request: people type passwords into username boxes, and a failed login
// must not write that into the log.
func noteUser(r *http.Request, username string) {
	if f, ok := r.Context().Value(logFieldsKey{}).(*logFields); ok {
		f.username = username
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// logRequests writes one line per authenticated request: client, method,
// path, username (if a handler noted one), status and duration. Never the
// body, never headers.
func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		fields := &logFields{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logFieldsKey{}, fields)))
		s.Logger.Info("request",
			"client", clientFrom(r).ID,
			"method", r.Method,
			"path", r.URL.Path,
			"username", fields.username,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message}})
}

// decodeJSON decodes a bounded, strict JSON body into dst, writing a 400 and
// returning false on any problem.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON body")
		return false
	}
	return true
}

type userView struct {
	Username string `json:"username"`
	FullName string `json:"full_name,omitempty"`
}

func viewOf(u users.User) userView {
	return userView{Username: u.Username, FullName: u.FullName}
}

func (s *server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		WebAuthnEnabled bool `json:"webauthn_enabled"`
	}{WebAuthnEnabled: s.WebAuthn != nil})
}

func (s *server) handleUsers(w http.ResponseWriter, _ *http.Request) {
	all := s.Users.All()
	views := make([]userView, 0, len(all))
	for _, u := range all {
		views = append(views, viewOf(u))
	}
	writeJSON(w, http.StatusOK, struct {
		Users []userView `json:"users"`
	}{Users: views})
}
```

- [ ] **Step 5: Declare the login response.** `helpers_test.go` references `sessionResponse`, so declare it now. Append to `internal/api/server.go`:

```go
// sessionResponse is returned by every successful login. KeyBearing says
// whether this session holds the user's key unlocked (always false for a
// verify-only client).
type sessionResponse struct {
	SessionToken string    `json:"session_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	KeyBearing   bool      `json:"key_bearing"`
	User         userView  `json:"user"`
}
```

There are no stub handlers: each of Tasks 11–14 registers its own routes in `New`, below the `// Routes added by later tasks go here` line.

- [ ] **Step 6: Run the tests and verify they pass**

Run: `go test ./internal/api/ -race`
Expected: PASS for `TestHealthz_UnauthenticatedAndTerse`, `TestClientAuth_RejectsMissingAndWrongToken`, `TestInfo_ReportsWebAuthn`, `TestUsers_ListsWithoutHashes` and `TestDecodeJSON_RejectsUnknownFieldsAndOversizedBodies`. The whole package is green at the end of this task and of every later one.

- [ ] **Step 7: Commit**

```bash
git add internal/api
git commit -m "Add API core: client tokens, request log, info and users" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 11: Password login and key release

**Files:**
- Create: `internal/api/login.go`, `internal/api/keys.go`
- Modify: `internal/api/server.go` (register two routes)
- Test: `internal/api/login_test.go`, `internal/api/keys_test.go`

**Dependencies:** Task 10

- [ ] **Step 1: Write the failing tests**

`internal/api/login_test.go`:

```go
package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// testPRFOutput is a stand-in PRF result; virtualwebauthn cannot produce one,
// so tests that need a PRF slot call keyring.Service directly.
var testPRFOutput = bytes.Repeat([]byte{7}, 32)

func TestPasswordLogin_ReturnsSession(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decode[sessionResponse](t, rec)
	require.NotEmpty(t, resp.SessionToken)
	require.Equal(t, userView{Username: "alice", FullName: "Alice"}, resp.User)
	require.False(t, resp.ExpiresAt.IsZero())
	require.False(t, resp.KeyBearing, "a verify-only client never gets a key-bearing session")
	require.Contains(t, rec.Body.String(), `"key_bearing":false`)
}

func TestPasswordLogin_InvalidCredentials(t *testing.T) {
	e := newTestEnv(t)
	for _, body := range []map[string]string{
		{"username": "alice", "password": "wrong"},
		{"username": "mallory", "password": testPassword},
	} {
		rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password", body)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Equal(t, "INVALID_CREDENTIALS", errorCode(t, rec))
	}
}

func TestPasswordLogin_RejectsUnknownFields(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword, "extra": "x"})
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "BAD_REQUEST", errorCode(t, rec))
}

func TestLogin_RateLimited(t *testing.T) {
	e := newTestEnv(t) // limiter: 3 failures per (user, client), 10 per client
	for range 3 {
		e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
			map[string]string{"username": "alice", "password": "wrong"})
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "RATE_LIMITED", errorCode(t, rec))
	require.NotEmpty(t, rec.Header().Get("Retry-After"))

	// Failures through the terminal never lock alice out of Miranda.
	e.passwordLogin(t, mirandaToken, "alice")
}

func TestLogin_UnknownUsernamesDoNotLockRealUsers(t *testing.T) {
	e := newTestEnv(t)
	for range 3 {
		e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
			map[string]string{"username": "mallory", "password": "wrong"})
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "mallory", "password": "wrong"})
	require.Equal(t, http.StatusUnauthorized, rec.Code, "unknown names only count towards the per-client cap")
	e.passwordLogin(t, terminalToken, "alice")
}

func TestPasswordLogin_KeyReleaseClientUnlocksKey(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "alice", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.True(t, decode[sessionResponse](t, rec).KeyBearing)

	keyRec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusOK, keyRec.Code, keyRec.Body.String())
	require.Len(t, decode[keyResponse](t, keyRec).KeyHex, 64)
}

func TestNonKeyReleaseClient_NeverUnlocks(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// UnlockWithPassword returns nil without unlocking anything when the user
// has slots but no password slot (it refuses to mint a second key). Real
// users always have a password slot, but key_bearing must come from the
// cache, not from that nil. Legacy data shaped like this: a PRF-only user.
func TestPasswordLogin_NoPasswordSlotIsNotKeyBearing(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	require.NoError(t, e.keyring.UnlockWithPRF(ctx, "bob", []byte("bob-credential"), testPRFOutput))
	e.keyring.Lock("bob")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "bob", "password": testPassword})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.False(t, decode[sessionResponse](t, rec).KeyBearing, "unlock returned no error but unlocked nothing")

	n, err := e.keyring.CountSlots(ctx, "bob")
	require.NoError(t, err)
	require.Equal(t, 1, n, "no second master key was minted")
}

func TestLogs_NeverContainSecrets(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) { d.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })

	session := e.passwordLogin(t, mirandaToken, "alice")
	keyRec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	key := decode[keyResponse](t, keyRec).KeyHex
	e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})

	logs := buf.String()
	require.Contains(t, logs, "/v1/login/password", "requests must be logged")
	require.Contains(t, logs, "username=alice", "verified usernames are logged")
	for _, secret := range []string{testPassword, session, key, mirandaToken, terminalToken} {
		require.NotContains(t, logs, secret)
	}
}

func TestLogs_FailedLoginDoesNotLogTypedUsername(t *testing.T) {
	var buf bytes.Buffer
	e := newTestEnv(t, func(d *Deps) { d.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })

	// The user typed their password into the username field.
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/login/password",
		map[string]string{"username": "Tr0ub4dor&3", "password": "Tr0ub4dor&3"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	require.Contains(t, buf.String(), "/v1/login/password")
	require.NotContains(t, buf.String(), "Tr0ub4dor")
}
```

`internal/api/keys_test.go`:

```go
package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/sessions"
)

func TestKeys_ForbiddenForNonKeyReleaseClient(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, terminalToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))
}

func TestKeys_LockedForUnknownOrLoggedOutUser(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/bob", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}

// Between a session's expiry and the next reaper run the key is still in
// the cache; it must not be released.
func TestKeys_LockedOnceTheKeyBearingSessionExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	e.passwordLogin(t, mirandaToken, "alice")
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	now = now.Add(2 * time.Hour) // expired; the reaper has not run
	rec := e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.Equal(t, "KEY_LOCKED", errorCode(t, rec))
}
```

- [ ] **Step 2: Run the tests and verify they fail**

Run: `go test ./internal/api/ -race`
Expected: FAIL to build: `undefined: keyResponse`. (After it builds, the login tests fail with 404: the routes aren't registered.)

- [ ] **Step 3: Register the routes.** In `internal/api/server.go`, add below the `// Routes added by later tasks go here` line in `New`:

```go
	v1.HandleFunc("POST /v1/login/password", s.handlePasswordLogin)
	v1.Handle("GET /v1/keys/{username}", s.requireKeyRelease(s.handleKey))
```

- [ ] **Step 4: Implement** `internal/api/login.go`, the password half (Task 13 appends the passkey half):

```go
package api

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/users"
)

type passwordLoginRequest struct {
	Username string        `json:"username"`
	Password secret.String `json:"password"`
}

// handlePasswordLogin verifies a password. For key_release clients it also
// unlocks (or bootstraps) the user's keyring, best-effort as in Miranda's
// original login handler: a keyring failure never fails the login, the
// session just isn't key-bearing. Other clients only verify identity.
func (s *server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	var req passwordLoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	client := clientFrom(r)

	if retryAfter, ok := s.Limiter.Allow(req.Username, client.ID); !ok {
		writeRateLimited(w, retryAfter.Seconds())
		return
	}
	u, ok := s.Users.Authenticate(req.Username, req.Password.Value())
	if !ok {
		s.Limiter.Fail(req.Username, client.ID, s.Users.Has(req.Username))
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}
	s.Limiter.Succeed(req.Username, client.ID)
	noteUser(r, u.Username) // only now: req.Username could have been a password

	var tryUnlock func() bool
	if client.KeyRelease {
		tryUnlock = func() bool { return s.unlockWithPassword(r.Context(), u.Username, req.Password) }
	}
	s.issueSession(w, r, u, tryUnlock)
}

// unlockWithPassword runs under the user's session lock (see
// sessions.Store.CreateWithUnlock) and reports whether the key is unlocked
// afterwards.
//
// "UnlockWithPassword returned nil" is not the answer: for a user whose
// slots include no password slot it returns nil without unlocking anything
// (it refuses to mint a second key). So the answer is whether the cache
// holds the key now.
func (s *server) unlockWithPassword(ctx context.Context, username string, password secret.String) bool {
	if err := s.Keyring.UnlockWithPassword(ctx, username, password.Value()); err != nil {
		s.Logger.Warn("keyring: unlock with password failed", "username", username, "error", err)
	}
	return s.keyUnlocked(username)
}

// keyUnlocked reports whether username's master key is in the cache.
func (s *server) keyUnlocked(username string) bool {
	key, ok := s.Keyring.Get(username)
	clear(key) // Get returns an independent copy
	return ok
}

// issueSession creates a session bound to the calling client and writes the
// login response, the final step shared by every login method. tryUnlock
// is nil for logins that must not unlock the key.
func (s *server) issueSession(w http.ResponseWriter, r *http.Request, u users.User, tryUnlock func() bool) {
	token, sess, err := s.Sessions.CreateWithUnlock(u.Username, clientFrom(r).ID, tryUnlock)
	if err != nil {
		s.Logger.Error("sessions: create failed", "username", u.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		SessionToken: token,
		ExpiresAt:    sess.ExpiresAt,
		KeyBearing:   sess.KeyBearing,
		User:         viewOf(u),
	})
}

// writeRateLimited writes 429 RATE_LIMITED with a Retry-After header in
// whole seconds (rounded up, at least 1), so clients can say "try again in
// N minutes".
func writeRateLimited(w http.ResponseWriter, retryAfterSeconds float64) {
	seconds := max(1, int(math.Ceil(retryAfterSeconds)))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "RATE_LIMITED",
		fmt.Sprintf("too many failed attempts, try again in %d seconds", seconds))
}
```

- [ ] **Step 5: Implement** `internal/api/keys.go`

```go
package api

import (
	"encoding/hex"
	"net/http"
)

type keyResponse struct {
	KeyHex string `json:"key_hex"`
}

// handleKey releases a user's unlocked master key (lowercase hex, 64 chars)
// to a key_release client. 409 KEY_LOCKED unless the user has a live
// key-bearing session and the key is in the cache. Checking the session
// too means an expired session can't release the key in the window before
// the reaper locks it. The key never appears in a log line (logRequests
// logs no bodies).
func (s *server) handleKey(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if !s.Users.Has(username) {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	noteUser(r, username)

	if !s.Sessions.HasKeyBearing(username) {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	key, ok := s.Keyring.Get(username)
	if !ok {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	writeJSON(w, http.StatusOK, keyResponse{KeyHex: hex.EncodeToString(key)})
	clear(key) // Get returns an independent copy; drop it once encoded
}
```

- [ ] **Step 6: Run the tests and verify they pass**

Run: `go test ./internal/api/ -race`
Expected: PASS for every test in the package. `TestLogs_NeverContainSecrets` also calls introspect and logout, which get a 404 until Task 12; the test only checks the log and passes either way.

- [ ] **Step 7: Commit**

```bash
git add internal/api
git commit -m "Add password login with best-effort unlock and key release" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 12: Introspect, logout and the lock-on-last-session rule

**Files:**
- Create: `internal/api/sessions.go`
- Modify: `internal/api/server.go` (register two routes)
- Test: `internal/api/sessions_test.go`

**Dependencies:** Task 11

- [ ] **Step 1: Write the failing test** at `internal/api/sessions_test.go`

```go
package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/sessions"
)

func TestIntrospect_ActiveForOwnClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, terminalToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code)
	resp := decode[introspectResponse](t, rec)
	require.True(t, resp.Active)
	require.Equal(t, "alice", resp.User.Username)
	require.False(t, resp.ExpiresAt.IsZero())
	require.False(t, resp.KeyBearing)
}

func TestIntrospect_ReportsKeyBearing(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.True(t, decode[introspectResponse](t, rec).KeyBearing)
}

func TestIntrospect_ForeignClientSessionInactive(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestIntrospect_UnknownTokenInactive(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": "nope"})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestLogout_IdempotentAndEndsSession(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	for range 2 {
		rec := e.call(t, terminalToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})
		require.Equal(t, http.StatusOK, rec.Code)
	}
	rec := e.call(t, terminalToken, http.MethodPost, "/v1/sessions/introspect", map[string]string{"session_token": session})
	require.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestLogout_LocksKeyOnlyOnLastKeyBearingSession(t *testing.T) {
	e := newTestEnv(t)
	first := e.passwordLogin(t, mirandaToken, "alice")
	second := e.passwordLogin(t, mirandaToken, "alice")

	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": first})
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": second})
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestLogout_TerminalNeverLocksMirandasKey(t *testing.T) {
	e := newTestEnv(t)
	e.passwordLogin(t, mirandaToken, "alice")
	terminal := e.passwordLogin(t, terminalToken, "alice")

	e.call(t, terminalToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": terminal})
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestExpiry_LocksKeyOnLastKeyBearingSession(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	e.passwordLogin(t, mirandaToken, "alice")
	require.Equal(t, http.StatusOK, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	now = now.Add(2 * time.Hour)
	store.Reap(e.keyring.Lock)
	_, unlocked := e.keyring.Get("alice")
	require.False(t, unlocked, "the reaper locks the key in the cache, not just in /v1/keys")
}

func TestLogout_AfterExpiryStillLocksKey(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := sessions.NewWithClock(time.Hour, func() time.Time { return now })
	e := newTestEnv(t, func(d *Deps) { d.Sessions = store })

	session := e.passwordLogin(t, mirandaToken, "alice")
	now = now.Add(2 * time.Hour) // expired, not reaped yet

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": session})
	require.Equal(t, http.StatusOK, rec.Code)
	_, unlocked := e.keyring.Get("alice")
	require.False(t, unlocked)
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/api/ -race -run 'Introspect|Logout|Expiry'`
Expected: FAIL to build: `undefined: introspectResponse`.

- [ ] **Step 3: Register the routes.** In `internal/api/server.go`, add below the Task 11 routes in `New`:

```go
	v1.HandleFunc("POST /v1/sessions/introspect", s.handleIntrospect)
	v1.HandleFunc("POST /v1/logout", s.handleLogout)
```

- [ ] **Step 4: Implement** `internal/api/sessions.go`

```go
package api

import (
	"net/http"
	"time"

	"github.com/archer-developer/miranda-auth/internal/secret"
)

type tokenRequest struct {
	SessionToken secret.String `json:"session_token"`
}

// introspectResponse: an inactive session is exactly {"active":false}.
// For an active one key_bearing is omitted when false.
type introspectResponse struct {
	Active     bool      `json:"active"`
	User       *userView `json:"user,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	KeyBearing bool      `json:"key_bearing,omitzero"`
}

// handleIntrospect reports whether a session is live for the calling
// client. Unknown, expired, logged-out and other-client sessions all read
// as {"active":false} with no further detail.
func (s *server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sess, ok := s.Sessions.Get(req.SessionToken.Value(), clientFrom(r).ID)
	if !ok {
		writeJSON(w, http.StatusOK, introspectResponse{})
		return
	}
	u, ok := s.Users.Get(sess.Username)
	if !ok { // user removed from config since login
		writeJSON(w, http.StatusOK, introspectResponse{})
		return
	}
	noteUser(r, u.Username)
	view := viewOf(u)
	writeJSON(w, http.StatusOK, introspectResponse{Active: true, User: &view, ExpiresAt: sess.ExpiresAt, KeyBearing: sess.KeyBearing})
}

// handleLogout ends a session (idempotent, also for an expired one) and
// locks the user's key when that was their last live key-bearing session
// (extraction plan §4.3). The lock runs inside Destroy, under the user's
// session lock, so a concurrent login can't slip in between.
func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, found := s.Sessions.Destroy(req.SessionToken.Value(), clientFrom(r).ID, func(username string) {
		s.Keyring.Lock(username)
		s.Logger.Info("keyring: locked after the last key-bearing session ended", "username", username, "reason", "logout")
	})
	if found {
		noteUser(r, username)
	}
	writeJSON(w, http.StatusOK, struct{}{})
}
```

- [ ] **Step 5: Run the tests and verify they pass**

Run: `go test ./internal/api/ -race`
Expected: PASS for every test in the package, including the new `Introspect*`, `Logout*` and `TestExpiry_LocksKeyOnLastKeyBearingSession`.

- [ ] **Step 6: Commit**

```bash
git add internal/api
git commit -m "Add introspect and logout with lock-on-last-session" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 13: Passkey login (discoverable) with per-client origins

**Files:**
- Modify: `internal/api/login.go` (append the passkey handlers)
- Modify: `internal/api/server.go` (register four routes)
- Create: `internal/api/passkeys.go` (registration half; Task 14 completes it)
- Test: `internal/api/passkey_login_test.go`

**Dependencies:** Task 12

- [ ] **Step 1: Write the failing test** at `internal/api/passkey_login_test.go`

```go
package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
)

func TestWebAuthnLogin_MirandaRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.passkeyLogin(t, mirandaToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	session := decode[sessionResponse](t, rec)
	require.Equal(t, "alice", session.User.Username)

	introspect := e.call(t, mirandaToken, http.MethodPost, "/v1/sessions/introspect",
		map[string]string{"session_token": session.SessionToken})
	require.True(t, decode[introspectResponse](t, introspect).Active)
}

func TestWebAuthnLogin_TerminalFromItsOwnOrigin(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.passkeyLogin(t, terminalToken, terminalOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestWebAuthnFinish_RejectsOriginNotAllowedForClient(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	// A valid passkey ceremony that ran on Miranda's origin, relayed by the
	// terminal: the RP accepts the origin, but the terminal client may not.
	rec := e.passkeyLogin(t, terminalToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "ORIGIN_NOT_ALLOWED", errorCode(t, rec))
}

func TestWebAuthnLogin_WithoutPRFDoesNotUnlock(t *testing.T) {
	e := newTestEnv(t)
	bootstrap := e.passwordLogin(t, mirandaToken, "alice")
	authenticator, credential := e.registerPasskey(t, bootstrap)
	e.call(t, mirandaToken, http.MethodPost, "/v1/logout", map[string]string{"session_token": bootstrap})
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)

	// virtualwebauthn doesn't simulate PRF, so this login carries no PRF
	// output: a valid session, but not key-bearing.
	rec := e.passkeyLogin(t, mirandaToken, mirandaOrigin, authenticator, credential)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, http.StatusConflict, e.call(t, mirandaToken, http.MethodGet, "/v1/keys/alice", nil).Code)
}

func TestWebAuthnFinish_RejectsMalformedCredential(t *testing.T) {
	e := newTestEnv(t)
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish",
		map[string]any{"challenge_id": "never-issued", "credential": map[string]string{}})
	require.Equal(t, http.StatusBadRequest, rec.Code, "an unparsable credential fails before the ceremony lookup")
	require.Equal(t, "BAD_CREDENTIAL", errorCode(t, rec))
}

func TestWebAuthnFinish_ChallengeIsSingleUse(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: mirandaOrigin}
	finish := map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)),
	}

	first := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish", finish)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	replay := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/finish", finish)
	require.Equal(t, http.StatusUnauthorized, replay.Code, "a consumed challenge must not log in twice")
	require.Equal(t, "INVALID_CEREMONY", errorCode(t, replay))
}

func TestWebAuthnFinish_CeremonyBoundToBeginningClient(t *testing.T) {
	e := newTestEnv(t)
	authenticator, credential := e.registerPasskey(t, e.passwordLogin(t, mirandaToken, "alice"))

	// Miranda begins; the terminal tries to finish with an assertion made
	// on its own origin, so only the ceremony binding can stop it.
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	begin := decode[struct {
		ChallengeID      string          `json:"challenge_id"`
		PublicKeyOptions json.RawMessage `json:"public_key_options"`
	}](t, rec)
	options, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKeyOptions))
	require.NoError(t, err)
	credential.Counter++
	rp := virtualwebauthn.RelyingParty{ID: testRPID, Name: "Test", Origin: terminalOrigin}

	finish := e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": begin.ChallengeID,
		"credential":   json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, *authenticator, *credential, *options)),
	})
	require.Equal(t, http.StatusUnauthorized, finish.Code)
	require.Equal(t, "INVALID_CEREMONY", errorCode(t, finish))
}

// virtualwebauthn can't produce PRF output, so the verify-only rule is
// tested on the helper that decides whether a passkey login unlocks.
func TestPRFUnlocker_IgnoresPRFFromVerifyOnlyClient(t *testing.T) {
	var buf bytes.Buffer
	s := &server{Deps: Deps{Logger: slog.New(slog.NewTextHandler(&buf, nil))}}

	unlock := s.prfUnlocker(t.Context(), Client{ID: "baby-terminal"}, "alice", []byte("credential"), testPRFOutput)
	require.Nil(t, unlock, "a verify-only client's login never unlocks")
	require.Contains(t, buf.String(), "PRF output from a verify-only client ignored")

	buf.Reset()
	require.Nil(t, s.prfUnlocker(t.Context(), Client{ID: "baby-terminal"}, "alice", []byte("credential"), nil))
	require.Empty(t, buf.String(), "no warning when the browser sent no PRF")

	require.NotNil(t, s.prfUnlocker(t.Context(), Client{ID: "miranda", KeyRelease: true}, "alice", []byte("credential"), testPRFOutput))
}

func TestWebAuthn_DisabledReturns404(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.WebAuthn = nil })
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/login/begin", nil)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "WEBAUTHN_DISABLED", errorCode(t, rec))
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/api/ -race -run 'WebAuthn|PRFUnlocker'`
Expected: FAIL to build: `s.prfUnlocker undefined`. (After it builds, `registerPasskey` gets a 404: the routes aren't registered.)

- [ ] **Step 3: Register the routes.** In `internal/api/server.go`, add below the Task 12 routes in `New`:

```go
	v1.HandleFunc("POST /v1/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	v1.HandleFunc("POST /v1/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	v1.Handle("POST /v1/webauthn/register/begin", s.requireKeyRelease(s.handleRegisterBegin))
	v1.Handle("POST /v1/webauthn/register/finish", s.requireKeyRelease(s.handleRegisterFinish))
```

- [ ] **Step 4: Append** the passkey half to `internal/api/login.go`. Extend its import block to:

```go
import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)
```

Append:

```go
// beginResponse carries WebAuthn options to the relaying backend, which
// hands public_key_options to the browser unchanged. ChallengeID is only
// set for login (registration is keyed by the session token).
type beginResponse struct {
	ChallengeID      string `json:"challenge_id,omitempty"`
	PublicKeyOptions any    `json:"public_key_options"`
}

type webauthnLoginFinishRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

func (s *server) requireWebAuthn(w http.ResponseWriter) bool {
	if s.WebAuthn == nil {
		writeError(w, http.StatusNotFound, "WEBAUTHN_DISABLED", "passkeys are disabled")
		return false
	}
	return true
}

// handleWebAuthnLoginBegin starts a discoverable (usernameless) login. The
// request has no body. The ceremony is bound to the calling client: only
// that client can finish it.
func (s *server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	assertion, challengeID, err := s.WebAuthn.BeginDiscoverableLoginFor(r.Context(), clientFrom(r).ID)
	if err != nil {
		s.Logger.Error("webauthn: begin login failed", "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{ChallengeID: challengeID, PublicKeyOptions: assertion})
}

// handleWebAuthnLoginFinish verifies the browser's assertion. The PRF
// output inside it unlocks the key only for key_release clients; other
// clients (the baby terminal) only ever verify identity, and their browser
// code must not request PRF at all.
func (s *server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req webauthnLoginFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	client := clientFrom(r)
	if !s.originAllowed(w, client, req.Credential, webauthn.AssertionOrigin) {
		return
	}

	username, credentialID, prfOutput, err := s.WebAuthn.FinishDiscoverableLoginFor(r.Context(), client.ID, req.ChallengeID, req.Credential)
	if errors.Is(err, webauthn.ErrCeremonyNotFound) {
		writeError(w, http.StatusUnauthorized, "INVALID_CEREMONY", "login ceremony expired, already used or begun by another client; start again")
		return
	}
	if err != nil {
		s.Logger.Warn("webauthn: discoverable login failed", "client", client.ID, "error", err)
		writeError(w, http.StatusUnauthorized, "INVALID_ASSERTION", "passkey login failed")
		return
	}
	u, ok := s.Users.Get(username)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_ASSERTION", "passkey login failed")
		return
	}
	noteUser(r, u.Username)
	s.issueSession(w, r, u, s.prfUnlocker(r.Context(), client, username, credentialID, prfOutput))
}

// prfUnlocker returns the tryUnlock for a passkey login, or nil when the
// login must not unlock: the client lacks key_release. PRF output from
// such a client is ignored, with a warning, since its browser code should
// never have requested PRF. For a key_release client the session is
// key-bearing iff the key is in the cache afterwards (PRF may be absent,
// or the key already warm from another session).
func (s *server) prfUnlocker(ctx context.Context, client Client, username string, credentialID, prfOutput []byte) func() bool {
	if !client.KeyRelease {
		if len(prfOutput) > 0 {
			s.Logger.Warn("webauthn: PRF output from a verify-only client ignored; its browser code must not request PRF",
				"client", client.ID, "username", username)
		}
		return nil
	}
	return func() bool {
		if len(prfOutput) > 0 {
			if err := s.Keyring.UnlockWithPRF(ctx, username, credentialID, prfOutput); err != nil {
				s.Logger.Warn("keyring: unlock with prf failed", "username", username, "error", err)
			}
		}
		return s.keyUnlocked(username)
	}
}

// ceremonyKey keys a registration or probe ceremony by purpose, the
// calling client and a SHA-256 of the session token, so the raw token is
// never held as a map key and one client can't touch another's ceremony.
func ceremonyKey(purpose, clientID string, sessionToken secret.String) string {
	sum := sha256.Sum256([]byte(sessionToken.Value()))
	return purpose + ":" + clientID + ":" + hex.EncodeToString(sum[:])
}

// originAllowed checks that a ceremony response was produced on one of the
// calling client's own origins, writing the error response if not.
func (s *server) originAllowed(w http.ResponseWriter, client Client, body []byte, extract func([]byte) (string, error)) bool {
	origin, err := extract(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_CREDENTIAL", "malformed passkey response")
		return false
	}
	if !slices.Contains(client.AllowedOrigins, origin) {
		s.Logger.Warn("webauthn: origin not allowed for client", "client", client.ID, "origin", origin)
		writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "this passkey ceremony ran on an origin this client may not use")
		return false
	}
	return true
}

// sessionUser resolves the calling client's session token to a username,
// writing 401 INVALID_SESSION if it isn't live.
func (s *server) sessionUser(w http.ResponseWriter, r *http.Request, token secret.String) (string, bool) {
	sess, ok := s.Sessions.Get(token.Value(), clientFrom(r).ID)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_SESSION", "session is not active")
		return "", false
	}
	noteUser(r, sess.Username)
	return sess.Username, true
}
```

`context`, `fmt`, `math`, `strconv`, `secret` and `users` were already used by the password half; the new imports are `crypto/sha256`, `encoding/hex`, `encoding/json`, `errors`, `slices` and `webauthn`.

- [ ] **Step 5: Create** `internal/api/passkeys.go` with the registration half:

```go
package api

import (
	"encoding/json"
	"net/http"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

// Passkey management (key_release clients only — passkeys are managed from
// Miranda's Profile screen). Ceremony state is keyed by ceremonyKey: the
// purpose, the client and a hash of the session token.

type registerFinishRequest struct {
	SessionToken secret.String   `json:"session_token"`
	Credential   json.RawMessage `json:"credential"`
	Nickname     string          `json:"nickname"`
}

func (s *server) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	creation, err := s.WebAuthn.BeginRegistration(r.Context(), username, ceremonyKey("reg", clientFrom(r).ID, req.SessionToken))
	if err != nil {
		s.Logger.Error("webauthn: begin registration failed", "username", username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{PublicKeyOptions: creation})
}

func (s *server) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req registerFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	if !s.originAllowed(w, clientFrom(r), req.Credential, webauthn.AttestationOrigin) {
		return
	}
	info, err := s.WebAuthn.FinishRegistration(r.Context(), username, ceremonyKey("reg", clientFrom(r).ID, req.SessionToken), req.Nickname, req.Credential)
	if err != nil {
		s.Logger.Warn("webauthn: finish registration failed", "username", username, "error", err)
		writeError(w, http.StatusBadRequest, "REGISTRATION_FAILED", "passkey registration failed")
		return
	}
	writeJSON(w, http.StatusOK, info)
}
```

- [ ] **Step 6: Run the tests and verify they pass**

Run: `go test ./internal/api/ -race`
Expected: PASS for every test in the package, including all nine `WebAuthn*`/`PRFUnlocker*` tests.

- [ ] **Step 7: Commit**

```bash
git add internal/api
git commit -m "Add passkey login and registration with per-client origins" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 14: PRF probe, credential list and delete

**Files:**
- Modify: `internal/api/passkeys.go` (append)
- Modify: `internal/api/server.go` (register four routes)
- Test: `internal/api/passkeys_test.go`

**Dependencies:** Task 13

- [ ] **Step 1: Write the failing test** at `internal/api/passkeys_test.go`

```go
package api

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/archer-developer/miranda-auth/internal/keyring"
)

func TestRegister_ForbiddenForNonKeyReleaseClient(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, terminalToken, "alice")

	rec := e.call(t, terminalToken, http.MethodPost, "/v1/webauthn/register/begin", map[string]string{"session_token": session})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "FORBIDDEN", errorCode(t, rec))
}

func TestRegister_RequiresLiveSession(t *testing.T) {
	rec := newTestEnv(t).call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/begin", map[string]string{"session_token": "nope"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "INVALID_SESSION", errorCode(t, rec))
}

func TestCredentials_ListAndDelete(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)

	list := e.listCredentials(t, session)
	require.Len(t, list, 1)
	require.Equal(t, "phone", list[0].Nickname)

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": list[0].ID})
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	require.Empty(t, e.listCredentials(t, session))
}

func TestCredentialsDelete_UserIsolation(t *testing.T) {
	e := newTestEnv(t)
	alice := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, alice)
	aliceCreds := e.listCredentials(t, alice)
	require.Len(t, aliceCreds, 1)

	bob := e.passwordLogin(t, mirandaToken, "bob")
	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": bob, "credential_id": aliceCreds[0].ID})
	require.Equal(t, http.StatusNoContent, rec.Code, "indistinguishable from deleting a missing id")
	require.Len(t, e.listCredentials(t, alice), 1, "bob must not be able to delete alice's passkey")
	require.Empty(t, e.listCredentials(t, bob))
}

// attachSlot gives the credential a keyring slot, as a successful PRF probe
// would (virtualwebauthn can't produce PRF). The user's key must be warm.
func (e *testEnv) attachSlot(t *testing.T, username, credentialIDB64 string) []byte {
	t.Helper()
	id, err := base64.RawURLEncoding.DecodeString(credentialIDB64)
	require.NoError(t, err)
	require.NoError(t, e.keyring.AddPasskeySlot(t.Context(), username, id, testPRFOutput))
	return id
}

func TestCredentialsDelete_RemovesSlotWhenAnotherSlotRemains(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice") // password slot
	e.registerPasskey(t, session)
	credID := e.listCredentials(t, session)[0].ID
	id := e.attachSlot(t, "alice", credID)

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": credID})
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	has, err := e.keyring.HasPasskeySlot(ctx, "alice", id)
	require.NoError(t, err)
	require.False(t, has, "the slot is removed together with the passkey")
	n, err := e.keyring.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 1, n, "the password slot stays")
}

func TestCredentialsDelete_RefusesToRemoveLastKeySlot(t *testing.T) {
	ctx := t.Context()
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)
	credID := e.listCredentials(t, session)[0].ID
	e.attachSlot(t, "alice", credID)
	// Legacy/hand-edited data: drop the password slot so the passkey's slot
	// is the only one left.
	require.NoError(t, e.krStore.DeleteSlot(ctx, "alice", keyring.SlotTypePassword, ""))

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/credentials/delete",
		map[string]string{"session_token": session, "credential_id": credID})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, "LAST_KEY_SLOT", errorCode(t, rec))
	require.Len(t, e.listCredentials(t, session), 1, "neither the passkey nor its slot was deleted")
	n, err := e.keyring.CountSlots(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestProbe_BeginRejectsUnknownCredential(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": session, "credential_id": "AAAA"})
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "UNKNOWN_CREDENTIAL", errorCode(t, rec))
}

func TestProbe_BeginReturnsOptionsForOwnCredential(t *testing.T) {
	e := newTestEnv(t)
	session := e.passwordLogin(t, mirandaToken, "alice")
	e.registerPasskey(t, session)
	id := e.listCredentials(t, session)[0].ID

	rec := e.call(t, mirandaToken, http.MethodPost, "/v1/webauthn/register/probe-begin",
		map[string]string{"session_token": session, "credential_id": id})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "public_key_options")
}
```

The PRF probe *finish* path (`AddPasskeySlot`) can't be driven end to end, because virtualwebauthn doesn't simulate PRF (as Miranda's own `TestService_KeyProbeRoundTrip` notes). Its pieces are tested in `internal/webauthn` and `internal/keyring`.

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./internal/api/ -race -run 'Register_|Credentials|Probe'`
Expected: FAIL. List, delete and probe return 404 (routes not registered). `TestRegister_*` already pass: Task 13 registered those routes.

- [ ] **Step 3: Register the routes.** In `internal/api/server.go`, add below the Task 13 routes in `New`:

```go
	v1.Handle("POST /v1/webauthn/register/probe-begin", s.requireKeyRelease(s.handleProbeBegin))
	v1.Handle("POST /v1/webauthn/register/probe-finish", s.requireKeyRelease(s.handleProbeFinish))
	v1.Handle("POST /v1/webauthn/credentials/list", s.requireKeyRelease(s.handleCredentialsList))
	v1.Handle("POST /v1/webauthn/credentials/delete", s.requireKeyRelease(s.handleCredentialDelete))
```

- [ ] **Step 4: Append** to `internal/api/passkeys.go`, and replace its import block with:

```go
import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)
```

Append:

```go
type credentialRequest struct {
	SessionToken secret.String `json:"session_token"`
	CredentialID string        `json:"credential_id"` // base64url, as CredentialInfo.ID
}

type probeFinishRequest struct {
	SessionToken secret.String   `json:"session_token"`
	Credential   json.RawMessage `json:"credential"`
}

// handleProbeBegin starts the follow-up assertion that captures a freshly
// registered passkey's PRF output (see internal/webauthn BeginKeyProbe).
func (s *server) handleProbeBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req credentialRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid credential_id")
		return
	}
	assertion, err := s.WebAuthn.BeginKeyProbe(r.Context(), username, ceremonyKey("probe", clientFrom(r).ID, req.SessionToken), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "UNKNOWN_CREDENTIAL", "no such passkey for this user")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{PublicKeyOptions: assertion})
}

// handleProbeFinish verifies the probe and wraps the master key under the
// passkey's PRF output. The caller must treat failure as "this passkey logs
// in but can't unlock encrypted data", never as undoing the registration.
func (s *server) handleProbeFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req probeFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	if !s.originAllowed(w, clientFrom(r), req.Credential, webauthn.AssertionOrigin) {
		return
	}
	credentialID, prfOutput, err := s.WebAuthn.FinishKeyProbe(r.Context(), username, ceremonyKey("probe", clientFrom(r).ID, req.SessionToken), req.Credential)
	if err != nil {
		s.Logger.Warn("webauthn: finish key probe failed", "username", username, "error", err)
		writeError(w, http.StatusBadRequest, "PROBE_FAILED", "passkey probe failed")
		return
	}
	if len(prfOutput) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "NO_PRF", "the authenticator did not return a PRF result")
		return
	}
	if err := s.Keyring.AddPasskeySlot(r.Context(), username, credentialID, prfOutput); err != nil {
		s.Logger.Warn("keyring: add passkey slot failed", "username", username, "error", err)
		writeError(w, http.StatusConflict, "SLOT_FAILED", "could not attach this passkey to the keyring")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleCredentialsList(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	list, err := s.WebAuthn.ListCredentials(r.Context(), username)
	if err != nil {
		s.Logger.Error("webauthn: list credentials failed", "username", username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	if list == nil {
		list = []webauthn.CredentialInfo{}
	}
	writeJSON(w, http.StatusOK, struct {
		Credentials []webauthn.CredentialInfo `json:"credentials"`
	}{Credentials: list})
}

// errLastKeySlot: deleting this passkey would remove the user's last
// keyring slot.
var errLastKeySlot = errors.New("api: refusing to delete the last keyring slot")

// handleCredentialDelete removes one of the session user's passkeys and its
// keyring slot. Deleting another user's (or a missing) id is a silent
// no-op with the same 204, so ownership never leaks.
//
// The slot goes first, then the credential: if the second step fails, the
// passkey still logs in but no longer unlocks, which is recoverable. The
// reverse order could leave an orphaned slot.
func (s *server) handleCredentialDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req credentialRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid credential_id")
		return
	}
	// Under the user's session lock, so the slot count can't change between
	// the check and the delete (a concurrent probe or login).
	err = s.Sessions.WithUserLock(username, func() error {
		return s.deleteCredentialAndSlot(r.Context(), username, id)
	})
	switch {
	case errors.Is(err, errLastKeySlot):
		s.Logger.Warn("keyring: refused to delete the last key slot", "username", username)
		writeError(w, http.StatusConflict, "LAST_KEY_SLOT",
			"this passkey holds the user's only keyring slot; deleting it would make encrypted data unreadable")
	case err != nil:
		s.Logger.Error("webauthn: delete credential failed", "username", username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) deleteCredentialAndSlot(ctx context.Context, username string, id []byte) error {
	hasSlot, err := s.Keyring.HasPasskeySlot(ctx, username, id)
	if err != nil {
		return err
	}
	if hasSlot {
		// Never fires in normal operation: the first login is always
		// password, so the password slot always exists. Protects against
		// legacy or hand-edited data. Zero slots would make the next login
		// mint a new master key and strand everything encrypted.
		n, err := s.Keyring.CountSlots(ctx, username)
		if err != nil {
			return err
		}
		if n <= 1 {
			return errLastKeySlot
		}
		if err := s.Keyring.RemoveSlotForCredential(ctx, username, id); err != nil {
			return err
		}
	}
	return s.WebAuthn.DeleteCredential(ctx, username, id)
}
```

- [ ] **Step 5: Run the whole API suite**

Run: `go test ./internal/api/ -race -v`
Expected: PASS for every test in `server_test.go`, `login_test.go`, `keys_test.go`, `sessions_test.go`, `passkey_login_test.go` and `passkeys_test.go`.

- [ ] **Step 6: Commit**

```bash
git add internal/api
git commit -m "Add PRF probe and passkey list/delete with a last-slot guard" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 15: `main.go` wiring, client resolution and the startup check

**Files:**
- Create: `cmd/miranda-auth/main.go`, `cmd/miranda-auth/wiring.go`
- Copy: `cmd/miranda-auth/main_test.go` (skeleton)
- Test: `cmd/miranda-auth/wiring_test.go`

**Dependencies:** Tasks 9, 14

- [ ] **Step 1: Copy the skeleton's `configFilePaths` tests**

```bash
cp ../miranda-service-skeleton/cmd/miranda-service/main_test.go cmd/miranda-auth/main_test.go
grep -n "archer-developer" cmd/miranda-auth/main_test.go || echo "no module imports"
```

Expected: `no module imports`.

- [ ] **Step 2: Write the failing test** at `cmd/miranda-auth/wiring_test.go`

```go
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
```

- [ ] **Step 3: Run the test and verify it fails**

Run: `go test ./cmd/miranda-auth/ -race`
Expected: FAIL to build: `undefined: resolveClients`, `undefined: checkStores`, `undefined: checkStorageFiles`, `undefined: configFilePaths`.

- [ ] **Step 4: Implement** `cmd/miranda-auth/wiring.go`

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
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
// user's leftovers, no key material), and passkeys stored under a
// different rp_id.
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
```

- [ ] **Step 5: Implement** `cmd/miranda-auth/main.go`

```go
// Command miranda-auth is the household's credential and key authority:
// passwords, passkeys, the keyring and login sessions for Miranda and the
// baby terminal (see README.md and CLAUDE.md). Startup order follows the
// skeleton: bootstrap logger → .env → config → real logger → run().
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/archer-developer/miranda-auth/internal/api"
	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/envfile"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/tlscert"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

const (
	dotEnvPath        = ".env"
	defaultConfigDir  = "config"
	configDirEnv      = "MIRANDA_AUTH_CONFIG_DIR"
	shutdownTimeout   = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
	ceremonyTTL       = 5 * time.Minute
	debugLogDir       = "logs"
	debugLogFile      = "debug.log"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if err := envfile.Load(dotEnvPath); err != nil {
		logger.Warn("failed to load .env, continuing with process environment", "error", err)
	}

	cfgDir := defaultConfigDir
	if v := os.Getenv(configDirEnv); v != "" {
		cfgDir = v
	}
	configPaths, err := configFilePaths(cfgDir, logger)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
	cfg, err := config.Load(configPaths...)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}

	realLogger, closeLogger, err := buildLogger(cfg.Logging)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
	logger = realLogger

	if err := run(cfg, logger); err != nil {
		logger.Error("fatal", "error", err)
		closeLogger()
		os.Exit(1)
	}
	closeLogger()
}

// configFilePaths lists every *.yaml file directly in cfgDir, sorted (the
// skeleton's semantics, covered by main_test.go). A missing directory means
// built-in defaults only — which fail validation here, by design.
func configFilePaths(cfgDir string, logger *slog.Logger) ([]string, error) {
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warn("config directory not found, using built-in defaults", "dir", cfgDir)
			return nil, nil
		}
		return nil, fmt.Errorf("main: read config dir %s: %w", cfgDir, err)
	}

	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		paths = append(paths, filepath.Join(cfgDir, entry.Name()))
	}
	logger.Info("config files discovered", "dir", cfgDir, "paths", paths)
	return paths, nil
}

func run(cfg config.Config, logger *slog.Logger) error {
	clients, err := resolveClients(cfg.Clients, os.Getenv)
	if err != nil {
		return err
	}
	registry, err := users.NewRegistry(cfg.Users)
	if err != nil {
		return fmt.Errorf("main: build user registry: %w", err)
	}

	if err := checkStorageFiles(cfg.Storage); err != nil {
		return err
	}
	for _, path := range []string{cfg.Storage.KeyringSQLitePath, cfg.Storage.WebAuthnSQLitePath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("main: create data dir for %s: %w", path, err)
		}
	}
	krStore, err := keyring.Open(cfg.Storage.KeyringSQLitePath)
	if err != nil {
		return fmt.Errorf("main: open keyring store: %w", err)
	}
	defer func() { _ = krStore.Close() }()
	waStore, err := webauthn.Open(cfg.Storage.WebAuthnSQLitePath)
	if err != nil {
		return fmt.Errorf("main: open webauthn store: %w", err)
	}
	defer func() { _ = waStore.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := checkStores(ctx, registry, krStore, waStore, cfg.WebAuthn, logger); err != nil {
		return err
	}

	kr := keyring.NewService(krStore, keyring.NewCache())
	var wa *webauthn.Service
	if cfg.WebAuthn.Enabled {
		ceremonies := webauthn.NewCeremonyStore(ceremonyTTL)
		go ceremonies.RunSweeper(ctx, ceremonyTTL)
		wa, err = webauthn.NewService(cfg.WebAuthn.RPID, cfg.WebAuthn.RPDisplayName, cfg.WebAuthn.RPOrigins,
			waStore, ceremonies, registry)
		if err != nil {
			return fmt.Errorf("main: configure webauthn: %w", err)
		}
	}

	sess := sessions.New(cfg.SessionTTL)
	go sess.RunReaper(ctx, cfg.SessionReaperInterval, func(username string) {
		kr.Lock(username)
		logger.Info("keyring: locked after the last key-bearing session ended", "username", username, "reason", "expiry")
	})

	limiter := ratelimit.New(cfg.LoginRateLimit.MaxFailures, cfg.LoginRateLimit.Window, cfg.LoginRateLimit.PerClientGlobalMax)
	go limiter.RunSweeper(ctx, cfg.LoginRateLimit.Window)

	handler := api.New(api.Deps{
		Clients:  clients,
		Users:    registry,
		Sessions: sess,
		Keyring:  kr,
		WebAuthn: wa,
		Limiter:  limiter,
		Logger:   logger,
	})

	if cfg.TLS.Enabled {
		if err := tlscert.EnsureSelfSigned(cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.Hosts); err != nil {
			return fmt.Errorf("main: prepare TLS certificate: %w", err)
		}
	}
	httpServer := &http.Server{Addr: cfg.HTTPAddr, Handler: handler, ReadHeaderTimeout: readHeaderTimeout}

	logger.Info("miranda-auth ready",
		"addr", cfg.HTTPAddr, "tls", cfg.TLS.Enabled, "webauthn", cfg.WebAuthn.Enabled,
		"clients", len(clients), "users", len(cfg.Users), "session_ttl", cfg.SessionTTL)
	return serveUntilInterrupted(ctx, httpServer, cfg.TLS, logger)
}

func serveUntilInterrupted(ctx context.Context, httpServer *http.Server, tlsCfg config.TLSConfig, logger *slog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", httpServer.Addr, "tls", tlsCfg.Enabled)
		if tlsCfg.Enabled {
			errCh <- httpServer.ListenAndServeTLS(tlsCfg.CertFile, tlsCfg.KeyFile)
			return
		}
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

// buildLogger is the skeleton's: info+ to stdout, and at "debug" the
// debug-level lines go to logs/debug.log instead of the journal.
func buildLogger(cfg config.LoggingConfig) (*slog.Logger, func(), error) {
	noop := func() {}

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Level)); err != nil {
		return nil, noop, fmt.Errorf("main: invalid logging.level %q: %w", cfg.Level, err)
	}

	stdoutLevel := max(level, slog.LevelInfo)
	stdoutHandler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: stdoutLevel})
	if level > slog.LevelDebug {
		return slog.New(stdoutHandler), noop, nil
	}

	if err := os.MkdirAll(debugLogDir, 0o755); err != nil {
		return nil, noop, fmt.Errorf("main: create debug log dir: %w", err)
	}
	debugPath := filepath.Join(debugLogDir, debugLogFile)
	debugWriter, err := os.OpenFile(debugPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, noop, fmt.Errorf("main: open debug log %s: %w", debugPath, err)
	}
	debugHandler := slog.NewTextHandler(debugWriter, &slog.HandlerOptions{Level: slog.LevelDebug})
	return slog.New(&levelSplitHandler{stdout: stdoutHandler, debugFile: debugHandler}), func() { _ = debugWriter.Close() }, nil
}

// levelSplitHandler routes records below Info to the debug file and the
// rest to stdout.
type levelSplitHandler struct {
	stdout    slog.Handler
	debugFile slog.Handler
}

func (h *levelSplitHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.stdout.Enabled(ctx, level) || h.debugFile.Enabled(ctx, level)
}

func (h *levelSplitHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < slog.LevelInfo {
		return h.debugFile.Handle(ctx, r)
	}
	return h.stdout.Handle(ctx, r)
}

func (h *levelSplitHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &levelSplitHandler{stdout: h.stdout.WithAttrs(attrs), debugFile: h.debugFile.WithAttrs(attrs)}
}

func (h *levelSplitHandler) WithGroup(name string) slog.Handler {
	return &levelSplitHandler{stdout: h.stdout.WithGroup(name), debugFile: h.debugFile.WithGroup(name)}
}
```

- [ ] **Step 6: Run the tests and build**

Every package now exists, so this is the first and only `go mod tidy` in the plan. It must keep every direct dependency from Task 1 at the same version.

Run: `go mod tidy && git diff --stat go.mod && go test ./cmd/miranda-auth/ -race && CGO_ENABLED=0 go build ./...`
Expected: `go.mod` changes at most in `// indirect` lines (no direct version changes), then `ok …/cmd/miranda-auth`, then a clean build with no output.

- [ ] **Step 7: Commit**

```bash
git add cmd/miranda-auth go.mod go.sum
git commit -m "Wire miranda-auth: clients, stores, startup check, reaper, TLS" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 16: Config template, env example, Makefile, README, CLAUDE.md

**Files:**
- Create: `config/config.yaml.dist`, `.env.example`, `Makefile`, `README.md`, `CLAUDE.md`

**Dependencies:** Task 15

- [ ] **Step 1: Write** `config/config.yaml.dist`

```yaml
# miranda-auth configuration template.
#
# Documents every field with its built-in default (internal/config.Default())
# and is checked into git; it is never loaded. For a real deployment copy it
# to config/config.yaml (every config/*.yaml is gitignored) and edit only
# what differs. Secrets never go in a config file — only the *name* of the
# environment variable that holds them (fields ending in _env). Use
# placeholder hosts here; real host names belong in the gitignored file.

# Address of the API. Loopback only: clients are backends on the same host.
http_addr: "127.0.0.1:8795"

# Self-signed HTTPS (generated on first start). Keep enabled: passwords,
# PRF outputs and master keys cross this connection. Clients pin cert.pem.
tls:
  enabled: true
  cert_file: "data/tls/cert.pem"
  key_file: "data/tls/key.pem"
  hosts: ["127.0.0.1", "localhost"]

# Passkeys. rp_id MUST equal the rp_id Miranda's passkeys were registered
# under (copy it from Miranda's config/webauthn.yaml), or every existing
# passkey and its keyring slot is orphaned.
webauthn:
  enabled: false
  rp_id: ""                # e.g. "miranda.example.com"
  rp_display_name: "Miranda"
  rp_origins: []           # e.g. ["https://miranda.example.com", "https://baby.miranda.example.com"]

# Session lifetime, and how often expired sessions are swept (a user's key
# is locked when their last key-bearing session ends — logout or expiry).
session_ttl: "720h"
session_reaper_interval: "1m"

# Failed password logins, counted per (username, client) plus a per-client
# cap across all usernames.
login_rate_limit:
  max_failures: 5
  window: "15m"
  per_client_global_max: 50

# Backends allowed to call the API, each with its own token (env var name).
# key_release: true lets a client unlock/read keys and manage passkeys —
# Miranda only. Every allowed_origins entry must be in webauthn.rp_origins.
clients: []
#  - id: miranda
#    token_env: MIRANDA_AUTH_CLIENT_TOKEN_MIRANDA
#    allowed_origins: ["https://miranda.example.com"]
#    key_release: true
#  - id: baby-terminal
#    token_env: MIRANDA_AUTH_CLIENT_TOKEN_BABY_TERMINAL
#    allowed_origins: ["https://baby.miranda.example.com"]
#    key_release: false

# Who may log in. password_hash: `make hashpw && ./hashpw '<password>'`.
# Every username already present in data/keyring.db or data/webauthn.db must
# be listed, or startup refuses (a missing user strands their wrapped key).
users: []
#  - username: alice
#    password_hash: "$2a$10$..."
#    full_name: "Alice"

storage:
  webauthn_sqlite_path: "data/webauthn.db"
  keyring_sqlite_path: "data/keyring.db"
  # Refuse to start when either file is missing instead of creating an empty
  # database. An empty keyring.db means the next login mints a new master key
  # and everything encrypted under the old one is lost. Keep true in
  # production; the built-in default is false only for tests and local runs.
  require_existing: true

logging:
  # debug | info | warn | error. At debug, debug lines go to logs/debug.log.
  level: "info"
```

- [ ] **Step 2: Write** `.env.example`

```dotenv
# Copy to .env and fill in. Real environment variables always win over this
# file. One token per client named in config clients[].token_env — each must
# be different. Generate with: openssl rand -hex 32
MIRANDA_AUTH_CLIENT_TOKEN_MIRANDA=
MIRANDA_AUTH_CLIENT_TOKEN_BABY_TERMINAL=
```

- [ ] **Step 3: Write** `Makefile`

```makefile
BINARY := miranda-auth
CMD := ./cmd/miranda-auth

.PHONY: build hashpw run fmt lint test check tools deploy

build:
	CGO_ENABLED=0 go build -o $(BINARY) $(CMD)

hashpw:
	CGO_ENABLED=0 go build -o hashpw ./cmd/hashpw

run: build
	./$(BINARY)

fmt:
	gofmt -w .
	goimports -w .

lint:
	golangci-lint run ./...

test:
	go test ./... -race

check: fmt lint test

tools:
	go install golang.org/x/tools/cmd/goimports@latest
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

deploy:
	./scripts/deploy.sh
```

- [ ] **Step 4: Write** `README.md`

````markdown
# miranda-auth

The household's credential and key authority. It owns password hashes,
WebAuthn passkeys, the per-user keyring (master keys) and login sessions for
[Miranda](../miranda) and the baby terminal. Clients are trusted backends on
the same host, each with its own static bearer token. Browsers never call
this service directly. Design: `miranda-baby-terminal/docs/plans/2026-12-09-miranda-auth-extraction-plan.md`.

## Build and test

```bash
make tools   # golangci-lint, goimports
make check   # fmt + lint + test -race
make build   # ./miranda-auth
make hashpw  # ./hashpw '<password>' prints a bcrypt hash
```

## Configure

1. `cp config/config.yaml.dist config/config.yaml`, then fill in `clients`,
   `users` and (to enable passkeys) `webauthn`.
2. `cp .env.example .env` and set one random token per client.
3. Give each client backend its token and `data/tls/cert.pem` (created on
   first start) to pin.

## API

All `/v1/*` endpoints need `Authorization: Bearer <client token>` and use
JSON. Errors have the shape `{"error":{"code","message"}}`.

| Endpoint | Who | Purpose |
|---|---|---|
| `GET /healthz` | anyone | liveness |
| `GET /v1/info` | any client | `{webauthn_enabled}` |
| `GET /v1/users` | any client | usernames and full names |
| `POST /v1/login/password` | any client | verify password → `{session_token, expires_at, key_bearing, user}` (key_release clients also unlock the key) |
| `POST /v1/webauthn/login/begin` (no body), `/finish` | any client | passkey login; the ceremony is bound to the client that began it, and the origin must be the client's own |
| `POST /v1/sessions/introspect` | any client | `{active, user, expires_at, key_bearing}` for its own sessions |
| `POST /v1/logout` | any client | end a session; locks the key after the last key-bearing session |
| `POST /v1/webauthn/register/*`, `/credentials/*` | key_release | passkey management; delete is `204` |
| `GET /v1/keys/{username}` | key_release | `{key_hex}`, or `409 KEY_LOCKED` unless a live key-bearing session exists |

Error codes: `UNAUTHORIZED_CLIENT` 401, `FORBIDDEN` 403, `BAD_REQUEST` 400,
`INVALID_CREDENTIALS` 401, `RATE_LIMITED` 429 (with `Retry-After` seconds),
`INVALID_SESSION` 401, `KEY_LOCKED` 409, `WEBAUTHN_DISABLED` 404,
`BAD_CREDENTIAL` 400, `ORIGIN_NOT_ALLOWED` 403, `INVALID_CEREMONY` 401,
`INVALID_ASSERTION` 401, `REGISTRATION_FAILED` 400, `UNKNOWN_CREDENTIAL` 404,
`PROBE_FAILED` 400, `NO_PRF` 422, `SLOT_FAILED` 409, `LAST_KEY_SLOT` 409,
`INTERNAL` 500.

## Deploy

```bash
MIRANDA_DEPLOY_HOST=user@host ./scripts/deploy.sh
```

**A restart locks every user's key.** Until each user logs in to Miranda's
web UI again, encrypted tools fail in every channel. The script asks for
confirmation (`MIRANDA_AUTH_DEPLOY_YES=1` skips the prompt). `config/*.yaml`,
`.env` and `data/` on the host are never touched.

The script refuses to deploy while `data/keyring.db` or `data/webauthn.db` is
missing on the host (`MIRANDA_AUTH_ALLOW_EMPTY=1` overrides it, for a
deliberately empty test install). With `storage.require_existing: true` the
service itself refuses to start without them too.

## First deploy / cutover

Moving Miranda's databases here is a one-time manual step (extraction plan
§5, Phase 4). Do it in this order:

1. **Rehearse on a copy first.** Copy both databases to a scratch directory,
   start a local miranda-auth on them with the production `users` and
   `webauthn.rp_id`, and check that startup passes the consistency check and
   that a password login unlocks the key. Compare the schemas
   (`sqlite3 <db> .schema`) with what this repo's stores create on an empty
   file; they must match.
2. **Stop Miranda** (`systemctl --user stop miranda`), so nothing writes to
   the databases while they are copied.
3. **Copy the databases with their journals.** They use SQLite's rollback
   journal, not WAL: copy `keyring.db` and `webauthn.db` and, if present,
   `keyring.db-journal` and `webauthn.db-journal` (a leftover journal holds
   an unfinished transaction that SQLite rolls back on the next open; the
   database without it can be corrupt). Copy into `~/miranda-auth/data/`
   with mode `600`.
4. **Check integrity:** `sqlite3 data/keyring.db 'PRAGMA integrity_check'`
   and the same for `webauthn.db`; both must print `ok`.
5. **Configure** `config/config.yaml` with `storage.require_existing: true`,
   the same `webauthn.rp_id` as Miranda, and every user that owns keyring or
   passkey rows (startup refuses otherwise).
6. **Deploy** with `./scripts/deploy.sh`, then log in once through Miranda so
   the key is unlocked.
````

- [ ] **Step 5: Write** `CLAUDE.md`

```markdown
# miranda-auth — project notes for Claude Code

The household's credential and key authority (passwords, passkeys, keyring,
sessions) for Miranda and the baby terminal. The design and its threat model
are in `../miranda-baby-terminal/docs/plans/2026-12-09-miranda-auth-extraction-plan.md`.
Read §2 (threat model) and §4.3 (key-lock invariant) before changing
anything in `internal/api` or `internal/sessions`.

## Conventions

Inherited from `../miranda-service-skeleton/CLAUDE.md` (binding):
- explanatory comments;
- no Docker, no CGO;
- `Default()`/`Load()`/`validate()` config;
- secrets only via `*_env` names;
- `.env` is dev-only;
- `fmt.Errorf("<pkg>: <what>: %w")` error wrapping;
- plain `net/http`;
- manual wiring in `main.go`;
- testify;
- `make check` before every commit.

Never put real host names, IPs or paths in tracked files.

## Architecture

```
Miranda backend ──┐  HTTPS + per-client bearer
Terminal backend ─┴──────────▶ internal/api ──▶ users (bcrypt)
                                     │      ──▶ webauthn (go-webauthn, webauthn.db)
                                     │      ──▶ keyring (master keys, keyring.db)
                                     └──────▶ sessions (in memory) + ratelimit
```

- **Key-lock invariant:** a user's key is unlocked iff they have ≥1 live
  key-bearing session.
  - Only `key_release` clients create key-bearing sessions, and only when
    the unlock succeeds.
  - The session store runs the keyring calls itself, under a per-user lock:
    `CreateWithUnlock` unlocks and inserts, `Destroy` (logout) and `Reap`
    (expiry, via `RunReaper`) delete and lock. Never split these again.
  - `key_bearing` is "the key is in the cache after the unlock attempt",
    never "the unlock call returned nil".
  - `/v1/keys` also requires a live key-bearing session, so an expired one
    can't release the key before the reaper runs.
- **Never strand a master key:** passkey deletion refuses to remove a user's
  last keyring slot (`LAST_KEY_SLOT`), and `storage.require_existing`
  refuses to start on a missing database. Zero slots means the next login
  mints a new key.
- **Client binding:** sessions are bound to the creating client, and so are
  passkey ceremonies (login: `BeginDiscoverableLoginFor`; registration and
  probe: `ceremonyKey`, which hashes the session token). Ceremonies must
  originate from the client's own `allowed_origins`
  (`webauthn.AssertionOrigin`/`AttestationOrigin`).
- **Rate limit:** `Allow` reserves an attempt; every allowed attempt ends in
  exactly one `Fail` or `Succeed`. Log a username only after it is verified
  (`noteUser`).
- **Ported code:**
  - from Miranda: `internal/keyring` and `internal/webauthn` (see their
    CLAUDE.md files);
  - from miranda-diary: `internal/tlscert` and `internal/secret`;
  - keep additive changes in separate files (`usernames.go`, `slots.go`,
    `inventory.go`, `origin.go`, `ceremony_owned.go`) so diffs against the
    originals stay readable.
- **Startup check:** `checkStores` refuses to start when keyring slots or
  passkey credentials name a user missing from config; handle-only rows for
  unknown users are only a warning.

## Testing

`make test`. API tests (`internal/api`) run the real stores in a temp dir
and drive passkeys with `github.com/descope/virtualwebauthn`. That library
doesn't simulate PRF, so the PRF unlock and slot paths are covered at the
keyring/webauthn package level.

## Deploying

`MIRANDA_DEPLOY_HOST=user@host ./scripts/deploy.sh`. A restart locks every
key (in-memory sessions and keys), so the script asks for confirmation.

## What's deliberately not here

- Docker, CI, an HTTP framework, a DI container, a mocking framework (family-wide).
- OAuth2/OIDC or cross-app single sign-on: clients are trusted backends with static tokens.
- Persistent sessions: restart = everyone logs in again (parity with Miranda).
- A user database or self-signup: users are config-defined.
- A keyring recovery key or password-change flow (known limitation, open question).
```

- [ ] **Step 6: Verify**

Run: `make check && make hashpw && ./hashpw test`
Expected: fmt and lint produce no diffs or findings, all tests pass, and a `$2a$10$…` line is printed.

- [ ] **Step 7: Commit**

```bash
git add config/config.yaml.dist .env.example Makefile README.md CLAUDE.md
git commit -m "Add config template, Makefile and docs" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 17: Deploy script

**Files:**
- Create: `scripts/deploy.sh`

**Dependencies:** Task 15 (it only builds `./cmd/miranda-auth`; it can run in parallel with Task 16)

- [ ] **Step 1: Write** `scripts/deploy.sh`

```bash
#!/usr/bin/env bash
# Deploys miranda-auth to MIRANDA_DEPLOY_HOST as a systemd --user service:
# cross-compiles a static linux/amd64 binary, installs it atomically, writes
# the unit, restarts, and health-checks /healthz over the self-signed TLS
# listener. Never touches config/*.yaml, .env or data/ on the host.
#
# A restart clears every session and unlocked key (both are in memory), so
# encrypted tools fail in every channel until users log in to Miranda
# again. The script asks first; MIRANDA_AUTH_DEPLOY_YES=1 skips the prompt.
#
# It also refuses to deploy while the keyring or webauthn database is missing
# on the host: a first start on empty databases would mint new master keys.
# MIRANDA_AUTH_ALLOW_EMPTY=1 overrides that for a deliberately empty install.
# The paths checked are the defaults (data/keyring.db, data/webauthn.db);
# keep them in sync with storage.* in the host's config.
set -euo pipefail
cd "$(dirname "$0")/.."

remote_host="${MIRANDA_DEPLOY_HOST:?set MIRANDA_DEPLOY_HOST, e.g. user@host}"
remote_dir="miranda-auth"
service_name="miranda-auth"
binary_name="miranda-auth"
healthz_port="8795" # keep in sync with config http_addr on the host
build_out="dist/${binary_name}-linux-amd64"
unit_file="$(mktemp)"
trap 'rm -f "$unit_file"' EXIT

if [ "${MIRANDA_AUTH_DEPLOY_YES:-}" != "1" ]; then
  echo "WARNING: restarting miranda-auth locks every user's key and logs everyone out."
  echo "         Encrypted tools stay unavailable until users log in to Miranda again."
  read -r -p "Continue? [y/N] " answer
  case "$answer" in
    y|Y|yes|YES) ;;
    *) echo "Aborted."; exit 1 ;;
  esac
fi

if [ "${MIRANDA_AUTH_ALLOW_EMPTY:-}" != "1" ]; then
  echo "==> Checking that the databases exist on ${remote_host}"
  if ! ssh "$remote_host" "test -f ~/${remote_dir}/data/keyring.db && test -f ~/${remote_dir}/data/webauthn.db"; then
    echo "ERROR: ~/${remote_dir}/data/keyring.db or webauthn.db is missing on the host." >&2
    echo "  Copy them from Miranda first (README, First deploy / cutover)," >&2
    echo "  or set MIRANDA_AUTH_ALLOW_EMPTY=1 for a deliberately empty install." >&2
    exit 1
  fi
fi

echo "==> Building $build_out (GOOS=linux GOARCH=amd64, CGO_ENABLED=0)"
mkdir -p dist
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$build_out" ./cmd/miranda-auth

cat >"$unit_file" <<EOF
[Unit]
Description=miranda-auth credential and key service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%h/${remote_dir}
ExecStart=%h/${remote_dir}/${service_name}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF

echo "==> Uploading binary and systemd unit to ${remote_host}:~/${remote_dir}"
ssh "$remote_host" "mkdir -p ~/${remote_dir}/data ~/${remote_dir}/config ~/${remote_dir}/logs ~/.config/systemd/user && chmod 700 ~/${remote_dir}/data"
scp -q "$build_out" "${remote_host}:~/${remote_dir}/${service_name}.new"
scp -q "$unit_file" "${remote_host}:~/.config/systemd/user/${service_name}.service"

echo "==> Installing and restarting on ${remote_host}"
ssh "$remote_host" bash -s -- "$remote_dir" "$service_name" "$healthz_port" <<'REMOTE'
set -euo pipefail
remote_dir="$1"
service_name="$2"
healthz_port="$3"

cd ~/"$remote_dir"
chmod +x ~/"$remote_dir"/"$service_name".new
mv ~/"$remote_dir"/"$service_name".new ~/"$remote_dir"/"$service_name"

systemctl --user daemon-reload
systemctl --user enable --now "$service_name" >/dev/null
systemctl --user restart "$service_name"

if [ "$(loginctl show-user "$(whoami)" --property=Linger --value 2>/dev/null)" != "yes" ]; then
  echo "WARNING: lingering is not enabled — service will stop when SSH session ends." >&2
  echo "  Run once: loginctl enable-linger $(whoami)" >&2
fi

echo "--- systemctl --user status $service_name ---"
systemctl --user --no-pager -l status "$service_name" || true

echo "--- health check ---"
# -k: self-signed certificate (internal/tlscert); TLS is still negotiated.
for i in 1 2 3 4 5; do
  if curl -fsSk -m 2 "https://localhost:${healthz_port}/healthz"; then
    echo
    exit 0
  fi
  sleep 1
done
echo "healthz check failed after restart" >&2
exit 1
REMOTE

echo "==> Deploy complete"
```

- [ ] **Step 2: Verify syntax and the prompt**

Run: `chmod +x scripts/deploy.sh && bash -n scripts/deploy.sh && MIRANDA_DEPLOY_HOST=nobody@invalid bash -c 'echo n | ./scripts/deploy.sh'; echo "exit=$?"`
Expected: the restart warning, `Aborted.`, and `exit=1`. Nothing is built or uploaded, and the database check (which needs SSH) is not reached.

- [ ] **Step 3: Commit**

```bash
git add scripts/deploy.sh
git commit -m "Add deploy script with restart confirmation" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 18: Smoke script and final verification

**Files:**
- Create: `scripts/smoke.sh`

**Dependencies:** all tasks

- [ ] **Step 1: Full gate**

Run: `make check`
Expected: no gofmt or goimports diff, no golangci-lint findings, and `ok` for every package: `internal/{api,config,consistency,envfile,keyring,ratelimit,secret,sessions,tlscert,users,webauthn}` and `cmd/miranda-auth`.

- [ ] **Step 2: Write** `scripts/smoke.sh`

The smoke run lives in one script, so it works from any shell (no job control, no state carried between commands). Config, databases and the TLS certificate all go to a temp dir through `MIRANDA_AUTH_CONFIG_DIR` and absolute paths, so nothing in the repo's `config/` or `data/` is touched. The service's PID goes to a file, and a trap stops it and removes the temp dir on any exit.

```bash
#!/usr/bin/env bash
# Local smoke run: starts a freshly built ./miranda-auth on a temp config,
# exercises login, key release, logout and the rate limit over HTTPS, and
# checks the log for leaked secrets. Leaves nothing behind.
# Usage: make build hashpw && ./scripts/smoke.sh
set -euo pipefail
cd "$(dirname "$0")/.."

smoke_dir="$(mktemp -d)"
cleanup() {
  if [ -f "$smoke_dir/pid" ]; then
    kill "$(cat "$smoke_dir/pid")" 2>/dev/null || true
  fi
  rm -rf "$smoke_dir"
}
trap cleanup EXIT

hash="$(./hashpw smoke-pass)"
mkdir -p "$smoke_dir/config"
cat >"$smoke_dir/config/config.yaml" <<YAML
http_addr: "127.0.0.1:18795"
tls:
  cert_file: "$smoke_dir/tls/cert.pem"
  key_file: "$smoke_dir/tls/key.pem"
clients:
  - id: miranda
    token_env: SMOKE_TOKEN_MIRANDA
    key_release: true
  - id: baby-terminal
    token_env: SMOKE_TOKEN_BABY
users:
  - username: alice
    password_hash: "$hash"
storage:
  webauthn_sqlite_path: "$smoke_dir/webauthn.db"
  keyring_sqlite_path: "$smoke_dir/keyring.db"
YAML

MIRANDA_AUTH_CONFIG_DIR="$smoke_dir/config" SMOKE_TOKEN_MIRANDA=m SMOKE_TOKEN_BABY=b \
  ./miranda-auth >"$smoke_dir/out.log" 2>&1 &
echo $! >"$smoke_dir/pid"

base="https://127.0.0.1:18795"
for _ in $(seq 1 50); do
  if curl -sfk -m 1 "$base/healthz" >/dev/null; then break; fi
  sleep 0.2
done

echo "1: $(curl -sk "$base/healthz")"
login="$(curl -sk -H 'Authorization: Bearer m' -d '{"username":"alice","password":"smoke-pass"}' "$base/v1/login/password")"
echo "2: $(echo "$login" | grep -o '"key_bearing":[a-z]*')"
token="$(echo "$login" | sed -E 's/.*"session_token":"([^"]+)".*/\1/')"
echo "3: $(curl -sk -H 'Authorization: Bearer m' "$base/v1/keys/alice")"
echo "4: $(curl -sk -H 'Authorization: Bearer b' "$base/v1/keys/alice")"
echo "5: $(curl -sk -H 'Authorization: Bearer m' -d "{\"session_token\":\"$token\"}" "$base/v1/logout")"
echo "6: $(curl -sk -H 'Authorization: Bearer m' "$base/v1/keys/alice")"
for _ in 1 2 3 4 5; do
  curl -sk -o /dev/null -H 'Authorization: Bearer b' -d '{"username":"alice","password":"wrong"}' "$base/v1/login/password"
done
limited="$(curl -sk -D - -o /dev/null -H 'Authorization: Bearer b' -d '{"username":"alice","password":"wrong"}' "$base/v1/login/password")"
echo "7: $(echo "$limited" | grep -iE '^HTTP|^retry-after' | tr -d '\r' | tr '\n' ' ')"

echo "8: $(grep -c ' request ' "$smoke_dir/out.log") request lines"
if grep -qE "smoke-pass|$token|Bearer" "$smoke_dir/out.log"; then
  echo "9: SECRET LEAKED"
  exit 1
fi
echo "9: no secrets in log"
```

- [ ] **Step 3: Run it**

Run: `chmod +x scripts/smoke.sh && bash -n scripts/smoke.sh && make build hashpw && ./scripts/smoke.sh && git status --short`

Expected output, in order:
1. `1: ok`
2. `2: "key_bearing":true`
3. `3: {"key_hex":"<64 hex chars>"}`
4. `4: {"error":{"code":"FORBIDDEN",…}}`
5. `5: {}`
6. `6: {"error":{"code":"KEY_LOCKED",…}}`
7. `7: HTTP/1.1 429 Too Many Requests Retry-After: <seconds>` (the limit is 5 failures per user and client)
8. `8: <at least 12> request lines`
9. `9: no secrets in log`

Then `git status --short` lists only `?? scripts/smoke.sh` (and the gitignored `miranda-auth` and `hashpw` binaries do not appear).

- [ ] **Step 4: Commit**

```bash
git add scripts/smoke.sh
git commit -m "Add local smoke script" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

## Self-review

**Contract coverage:**

| Contract | Tasks / tests |
|---|---|
| A-1 | T3 (`TestValidate_*`, `TestLoad_*`) |
| A-2 | T10 (`TestClientAuth_*`), T15 (`TestResolveClients_*`) |
| A-3 | T11 (`TestNonKeyReleaseClient_NeverUnlocks`, `TestKeys_ForbiddenForNonKeyReleaseClient`), T14 (`TestRegister_ForbiddenForNonKeyReleaseClient`) |
| A-4 | T7 (`TestCreateWithUnlock_*`), T11 (`TestPasswordLogin_*`, including `TestPasswordLogin_NoPasswordSlotIsNotKeyBearing`) |
| A-5 | T6 (`origin.go`, `TestDiscoverableLoginFor_BoundToOwner`), T13 (`TestWebAuthnLogin_*`, `TestWebAuthnFinish_*`, `TestPRFUnlocker_IgnoresPRFFromVerifyOnlyClient`) |
| A-6 | T12 (`TestIntrospect_*`) |
| A-7 | T7 (`TestDestroy_*`), T12 (`TestLogout_*`, including `TestLogout_AfterExpiryStillLocksKey`) |
| A-8 | T7 (`TestReap_*`, `TestRunReaper_*`, `TestKeyLockInvariant_UnderConcurrentLoginLogout`), T12 (`TestExpiry_LocksKeyOnLastKeyBearingSession`), T15 (reaper goroutine) |
| A-9 | T13, T14 (`TestCredentials*`, `TestProbe_*`, `TestCredentialsDelete_UserIsolation`) |
| A-10 | T7 (`TestHasKeyBearing_IgnoresExpiredSessions`), T11 (`keys.go`, `TestKeys_*`) |
| A-11 | T10 (`TestHealthz_*`, `TestInfo_*`, `TestUsers_*`) |
| A-12 | T8 (`TestAllow_*`, `TestFail_UnknownUserCountsOnlyTowardsClientCap`, `TestAllow_ReservesInFlightAttempts`, `TestSweep_*`), T11 (`TestLogin_*`), T15 (sweeper goroutine), T18 (429 + `Retry-After`) |
| A-13 | T5, T6 (inventory), T9, T15 (`TestCheckStores_*`) |
| A-14 | T2 (`secret`), T10 (`logRequests`, `noteUser`), T11 (`TestLogs_*`), T18 (log check) |
| A-15 | T2 (`tlscert`), T15, T18 |
| A-16 | T4 |
| A-17 | T1, T16 |
| A-18 | T17 |
| A-19 | T3 (`require_existing`), T5 (`HasPasskeySlot`, `CountSlots`), T14 (`TestCredentialsDelete_RefusesToRemoveLastKeySlot`, `TestCredentialsDelete_RemovesSlotWhenAnotherSlotRemains`), T15 (`TestCheckStorageFiles`), T17 (database guard) |
| A-20 | T6 (`TestCeremonyStore_Sweep*`, `TestDiscoverableLoginFor_BoundToOwner`), T13 (`ceremonyKey`, `TestWebAuthnFinish_CeremonyBoundToBeginningClient`), T15 (sweeper goroutine) |

**Placeholders:** none. Every code step has complete code. There are no stub handlers: each of T10–T14 registers the routes it implements, so `go test ./internal/api/` is green at the end of each of those tasks.

**Type consistency, checked across tasks:**
- `sessionResponse` (with `KeyBearing`), `userView`, `errorBody`, `keyResponse`, `introspectResponse` (with `KeyBearing`), `beginResponse`, `tokenRequest`, `credentialRequest`;
- `Deps` and `Client`; `server.{keyUnlocked,unlockWithPassword,prfUnlocker,issueSession,deleteCredentialAndSlot}`, `ceremonyKey`, `writeRateLimited`, `errLastKeySlot`;
- `sessions.Store.{CreateWithUnlock,Get,HasKeyBearing,WithUserLock,Destroy,Reap,RunReaper}`;
- `ratelimit.Limiter.{Allow,Fail,Succeed,Sweep,RunSweeper}`, where `Allow` returns `(retryAfter, ok)` and `Fail` takes `knownUser`;
- `keyring.Store.Usernames`, `keyring.Service.{HasPasskeySlot,CountSlots}`;
- `webauthn.Store.{CredentialUsernames,HandleUsernames,CountForeignRPIDCredentials}`, `webauthn.{AssertionOrigin,AttestationOrigin,ErrCeremonyNotFound}`, `webauthn.Service.{BeginDiscoverableLoginFor,FinishDiscoverableLoginFor}`, `webauthn.CeremonyStore.{Sweep,RunSweeper,Len}`;
- `consistency.UnknownUsernames`;
- `users.Registry.{Get,Has,All,Authenticate}`;
- `config.StorageConfig.RequireExisting`.

**Ordering:** T11 → T12 → T13 → T14 is a chain (shared `server.go` route block, `login.go`, `passkeys.go` and test helpers). T13's test helpers call register begin/finish, so T13 implements them together with login. `go.mod` is written once in T1 and tidied once in T15.

**Commands:** sibling repos are reached through `../miranda`, `../miranda-diary` and `../miranda-service-skeleton` from the repo root; no environment variables are assumed. Lint runs in T2, T5, T6 (the ported packages) and in `make check` (T16, T18).

**Review swarm fixes applied (2026-12-10):** atomic key-lock via per-user locks in the session store (B1); T11–T14 chained, stubs removed (B2); `key_bearing` from the cache (M3); `require_existing`, deploy database guard, last-slot guard with slot-first deletion, handle-only users as a warning (M4); reserve-then-commit rate limiter with sweeping, known-user counting and `Retry-After` (M5); swept, hashed, client-bound ceremonies (M6); errcheck exclusions and per-port lint (M7); one `go get` in T1, one tidy in T15 (M8); verified-only username logging, `key_bearing`/`expires_at` in responses, `/v1/keys` requires a live key-bearing session, logout-after-expiry and PRF-ignored tests, T17 needs only T15, temp-dir smoke script, README cutover section.

**Contract changes this plan makes to the extraction plan** (applied to the extraction plan and the terminal spec; Plans B and C read them):
1. `POST /v1/webauthn/login/begin` takes no body. The origin is enforced at finish from the browser's `clientDataJSON`, and the ceremony is bound to the client that began it (`401 INVALID_CEREMONY` otherwise, also for an expired or reused challenge).
2. PRF output travels inside the assertion (`credential`), not as a separate `prf_output` field. Clients without `key_release` have it ignored with a warning, not rejected; their browser code must not request PRF.
3. A keyring-unlock failure never fails a login (Miranda's current behaviour). The session is simply not key-bearing, and there is no `KEYRING_UNLOCK_FAILED`. Login and introspect responses report `key_bearing` and `expires_at`.
4. `users[].full_name` replaces `display_name`, matching Miranda's `users.yaml` key.
5. `credentials/delete` returns `204` for owned, foreign or missing ids alike, except `409 LAST_KEY_SLOT` when the passkey's slot is the user's last keyring slot.
6. A failed passkey assertion is `401 INVALID_ASSERTION`; an unknown, expired, reused or foreign ceremony is `401 INVALID_CEREMONY`.
7. A blocked password login is `429 RATE_LIMITED` with `Retry-After` (seconds). Per-user counting covers only configured usernames.
8. `GET /v1/keys/{username}` additionally requires a live key-bearing session.
9. `storage.require_existing` (true in production) refuses to start without both database files.
