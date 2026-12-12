> **ARCHIVED (2026-12-12).** Moved from `miranda-baby-terminal/docs/plans/` to live next to the code it describes. Executed: miranda-auth is built, deployed and cut over. Decisions extracted to [ADR 001](../../adr/001-central-credential-and-key-authority.md), [ADR 002](../../adr/002-key-lifecycle-and-lock-invariant.md), [ADR 003](../../adr/003-login-rate-limiting.md). The status and pending items recorded below remain authoritative; relative links in the body are historical.

# Plan: extract auth and key management from Miranda into `miranda-auth`

> **Status:** draft rev 3 (2026-12-10). Rev 2 folded in the spec review swarm findings and these decisions:
> - static per-client tokens, no OAuth/OIDC;
> - clients without `key_release` only verify credentials and never unlock keys.
>
> Rev 3 aligns §4 with Plan A (`docs/plans/2026-12-10-miranda-auth-service-plan.md`) after its review: the final API contract and error codes, atomic key locking, the last-slot guard, `storage.require_existing`, client-bound ceremonies, the rate-limit details, and the relay requirements for Plan C (§5.2).
>
> 2026-12-11 (owner decision, Plan C): §4.1, §4.2 and §4.3 now state miranda-auth's real logout rule for expired sessions (E2): logging out an expired session the reaper hasn't removed yet locks the key when it was the last key-bearing one; only an already-reaped session locks nothing.
>
> **Driver:** `miranda-baby-terminal` (docs/prd/index.md) must log in with the same passwords and passkeys as Miranda and use one key store managed from Miranda's UI.
> **Consumer spec:** docs/plans/2026-12-09-baby-terminal-spec.md

## 1. Decision summary

- **Not OAuth/OIDC, not single sign-on.** Each app keeps its own login page and its own host-only session cookie. The user logs in to each app separately, with the same password and passkeys.
- **`miranda-auth` is the central authority for credentials and keys.** It owns:
  - credentials (password hashes);
  - WebAuthn passkeys;
  - the keyring (master keys);
  - login sessions.
- **Trusted-backend model.** App backends talk to `miranda-auth` over HTTPS with a **static bearer token per client**, the same pattern Miranda uses for MCP servers. Browsers never talk to `miranda-auth` directly.
- **`miranda-auth` verifies every proof itself.** A backend only relays raw browser payloads; it can never just assert that a user is authenticated.
  - Passwords are checked against bcrypt.
  - Passkeys are checked by WebAuthn assertion: challenge, origin, signature and sign count.
- **Keys are unlocked and released only for clients with `key_release: true` (Miranda).**
  - Logins from other clients (the terminal) **verify the credentials and nothing more**: no keyring unlock or bootstrap.
  - Their sessions never affect a key's lock state.
  - Key lifetime is therefore exactly what it is today: it depends only on Miranda sessions.

## 2. Threat model and limits

| Concern | Mitigation |
|---|---|
| A stolen client token can call the API as that client | Per-client tokens (`clients[].token_env`) and per-client permissions (`key_release`, `allowed_origins`). The terminal's token can never unlock or read keys. Constant-time compare; fail closed on an empty token. |
| A compromised backend fakes "user X logged in" | Impossible: a session is created only after `miranda-auth` itself verifies a password or a WebAuthn assertion against its own challenge and `allowed_origins`. |
| Brute force through one client locks the owner out of another | The rate limit is keyed per **(username, client)** and counts only configured usernames. Failures through the terminal never block Miranda logins. There is also a per-client global cap over all failures. Attempts are reserved atomically, so parallel guesses can't exceed the limit. |
| A first start on empty databases mints new master keys | `storage.require_existing: true` (production) refuses to start without both database files; the deploy script refuses to deploy onto a host where they are missing. Passkey deletion never removes a user's last keyring slot (`LAST_KEY_SLOT`). |
| Secrets in transit (passwords, PRF outputs, master keys) | TLS is mandatory. Self-signed is fine on loopback/LAN, as in `miranda-diary/internal/tlscert`. Clients pin the certificate. |
| A `key_release` client reads any *unlocked* user's key without that user's session | Accepted. Today the Miranda process already holds every unlocked key and uses it in Telegram, voice and HA turns with no web session. |
| `miranda-auth` is down | No new logins. Miranda's encrypted MCP tools **fail the call** with an explicit "auth service unavailable" error; they never proceed without the key. Other features keep working, and so does OAuth2 (it has its own server-held key, `internal/oauth2/provider.go:7-9`). Within the 60 s cache, app sessions still validate; after that, apps answer `502`, not `401`, so users aren't logged out. |
| `miranda-auth` restarts | All sessions and unlocked keys are lost (in memory, parity). See §4.5 for the operational consequence. |

## 3. What moves, what stays (Miranda call sites)

| Today in Miranda | After |
|---|---|
| `users.yaml` `password_hash` | `miranda-auth` `users[].password_hash` |
| `users.yaml` other fields (`full_name`, `language`, `timezone`, `ha_user_id`, `telegram_name`) | **Stay in Miranda.** `users.Registry` remains (without `password_hash` and `Authenticate`) and still resolves HA, Telegram and display-name mappings (`httpapi/server.go:195`, `httpapi/telegram.go:81`, `orchestrator.go:275`). At startup Miranda calls `GET /v1/users` and logs a `Warn` for any Miranda user unknown to `miranda-auth`. That's a warning, not fatal, so Miranda can still start while `miranda-auth` is down. |
| `cmd/hashpw` | Moves to `miranda-auth` |
| `internal/webauthn` + `data/webauthn.db` | `miranda-auth`. `webauthn.NewService` there loads users from its own `users[]`, not from Miranda's registry (`service.go:349`). The passkeys-disabled mode (`webauthn.enabled: false`) moves too. Miranda learns it from `GET /v1/info` and hides the biometric button and the passkey section accordingly (today `webui.go:282-285` checks for nil). |
| `internal/keyring` (service, cache) + `data/keyring.db` | `miranda-auth`. `keyring.Wrap/Unwrap` (crypto helpers only) are **copied** into Miranda's `internal/oauth2`, which uses them with its own server-held key. Phase 5 must not delete them. |
| `internal/session` | `miranda-auth`, in memory. Miranda depends on a `SessionValidator` interface (introspect with a 60 s cache) everywhere it used `*session.Store`: `internal/webui` middleware (`auth.go:17-40`) and **`internal/httpapi.authorize`** (`server.go:223-242`, covering `/api/v1/input` and `/ws/logs`, `/ws/chat/{username}`). The bearer path (`server.auth_token`) stays local and unchanged. |
| `internal/webui` login, passkey management (`profile.js`), `static/js/webauthn.js` | **Stay in Miranda.** Handlers become relays: `auth.go`, `webauthn.go`, the passkey CRUD endpoints. |
| Key injection (`agent_loop/mcp_dispatch.go:48-61`, the only non-test `keyring.Get`) | **Stays.** It uses a `KeyProvider` interface (§4.4). |
| `internal/oauth2` | **Unchanged.** It never used the per-user keyring. |
| `cmd/miranda/main.go` wiring (`:362` registry, `:385` webauthn, `:397-402` keyring, `:541` webui, `:561` httpapi) | Rewired. `auth.mode: local\|remote` picks local or HTTP implementations of `Authenticator`, `SessionValidator`, `PasskeyService` and `KeyProvider`. |

## 4. `miranda-auth` contract

A Go service built from the skeleton (`github.com/archer-developer/miranda-auth`):
- plain `net/http`;
- SQLite through `modernc.org/sqlite`;
- `systemd --user`;
- `config.yaml.dist`;
- secrets read from env vars named in config.

Default address `https://127.0.0.1:8795`.

### 4.1 Config

```yaml
http_addr: "127.0.0.1:8795"
tls: { enabled: true, cert_file: data/tls/cert.pem, key_file: data/tls/key.pem, hosts: ["127.0.0.1", "localhost"] }
webauthn:
  enabled: true
  rp_id: "<MIRANDA_HOST>"                 # MUST equal Miranda's current rp_id (see §6)
  rp_display_name: "Miranda"
  rp_origins: ["https://<MIRANDA_HOST>", "https://baby.<MIRANDA_HOST>"]
session_ttl: 720h
session_reaper_interval: 1m
keys:
  lock_on_expiry: false                   # production; code default true (see §4.3)
login_rate_limit: { max_failures: 5, window: 15m, per_client_global_max: 10 }  # production value (owner decision, 2026-12-11)
clients:
  - id: miranda
    token_env: MIRANDA_AUTH_CLIENT_TOKEN_MIRANDA
    allowed_origins: ["https://<MIRANDA_HOST>"]
    key_release: true
  - id: baby-terminal
    token_env: MIRANDA_AUTH_CLIENT_TOKEN_BABY_TERMINAL
    allowed_origins: ["https://baby.<MIRANDA_HOST>"]
    key_release: false
users:
  - username: alice
    password_hash: "$2a$..."
    full_name: "..."                      # same key as Miranda's users.yaml
storage:
  webauthn_sqlite_path: data/webauthn.db
  keyring_sqlite_path: data/keyring.db
  require_existing: true                  # refuse to start if either file is missing
```

`validate()` rejects:
- duplicate client ids or token env names, an empty client id or `token_env`;
- an empty `rp_id` or `rp_origins` while `webauthn.enabled`;
- `allowed_origins` that are not a subset of `rp_origins`;
- no users, a user without `password_hash`, or a duplicate username.

At startup an empty client token, or two clients with the same token value, is fatal.

**`keys.lock_on_expiry`.** When true (the built-in default), session expiry locks the key and `/v1/keys` requires a live key-bearing session (the strict §4.3 rule). When false (production), expiry never locks the key and `/v1/keys` needs only an unlocked key, so voice, Telegram, HA and scheduled jobs keep key access until logout or a restart, as today. In both modes logout locks when it ends the user's last key-bearing session, also an expired one the reaper hasn't removed yet (§4.3).

**`storage.require_existing`.** When true (production), startup fails if either database file is missing, instead of creating an empty one. An empty `keyring.db` would make the next login mint a new master key, and everything encrypted under the old key would be lost. The default is false (tests and local runs).

**Startup consistency check (fatal).** `miranda-auth` refuses to start, and logs the offending usernames, if `keyring_slots` or `webauthn_credentials` contain a username not in `users[]`. This is because wrapped keys are AAD-bound to the username (`keyring/crypto.go:97`), so a rename or omission would silently strand them.

**Warning checks.**
- `webauthn_users` rows (user handles) for usernames not in `users[]` that have no credentials: a `Warn`, not fatal. They hold no key material (an unfinished registration or a removed user's leftovers).
- `webauthn_credentials` rows whose `rpid` differs from `rp_id` (orphaned passkeys): a `Warn` with the count.

### 4.2 HTTP API

Rules for every endpoint:
- **Auth:** every `/v1/*` call requires `Authorization: Bearer <client token>`. `GET /healthz` is unauthenticated and returns no detail.
- **Format:** JSON bodies, at most 64 KB, decoded strictly (unknown fields are `400 BAD_REQUEST`). Relays must send exactly the fields below (§5.2).
- **Errors:** `{"error":{"code","message"}}`.
- **Session tokens:** opaque, 32 random bytes, base64url. The service stores only their SHA-256. Each session records `client` and `key_bearing`. A session is valid only for the client that created it.
- **`key_bearing`:** true iff, after the login's unlock attempt, the user's key is in the cache. Only `key_release` clients attempt an unlock.

| Endpoint | Input | Output | Notes / errors |
|---|---|---|---|
| `GET /v1/info` | n/a | `{webauthn_enabled}` | |
| `GET /v1/users` | n/a | `{users:[{username, full_name?}]}` | No hashes. |
| `POST /v1/login/password` | `{username, password}` | `{session_token, expires_at, key_bearing, user:{username, full_name?}}` | Verifies bcrypt. **Only for `key_release` clients** it also unlocks or bootstraps the keyring (`UnlockWithPassword`), best-effort as Miranda does today: an unlock failure is logged (`Warn`) and the login still succeeds with `key_bearing:false`. Errors: `INVALID_CREDENTIALS` 401 (same for an unknown user), `RATE_LIMITED` 429 with `Retry-After` (seconds). |
| `POST /v1/webauthn/login/begin` | none (no body) | `{challenge_id, public_key_options}` | The ceremony is bound to the calling client. Single-use challenge, 5 min TTL, swept when abandoned. `WEBAUTHN_DISABLED` 404 when passkeys are off. |
| `POST /v1/webauthn/login/finish` | `{challenge_id, credential}` | same as password login | `credential` is the browser's `PublicKeyCredential` JSON, PRF extension results included. Checks, in order: `clientDataJSON.origin` ∈ the client's `allowed_origins` (`ORIGIN_NOT_ALLOWED` 403; unparsable credential `BAD_CREDENTIAL` 400); the ceremony exists, is unexpired, unused and was begun by this client (`INVALID_CEREMONY` 401); the assertion verifies (`INVALID_ASSERTION` 401). PRF output unlocks the key (`UnlockWithPRF`) **only for `key_release` clients**; from other clients it is ignored with a `Warn` (not rejected), and their browser code must not request PRF. |
| `POST /v1/sessions/introspect` | `{session_token}` | `{active, user?, expires_at?, key_bearing?}` | Exactly `{"active":false}` for unknown, expired or logged-out sessions, and for a session of **another client**. `key_bearing` is omitted when false. |
| `POST /v1/logout` | `{session_token}` | `{}` | Idempotent, also for an expired session. §4.3 lock rule: logging out an expired session that the reaper hasn't removed yet locks the key if it was the user's last key-bearing session; a token the reaper already removed is unknown, and its logout locks nothing. |
| `POST /v1/webauthn/register/begin` | `{session_token}` | `{public_key_options}` | **`key_release` clients only** (`FORBIDDEN` 403); `INVALID_SESSION` 401. |
| `POST /v1/webauthn/register/finish` | `{session_token, credential, nickname}` | credential info `{id, nickname, …}` | Origin check as for login. `REGISTRATION_FAILED` 400. |
| `POST /v1/webauthn/register/probe-begin` | `{session_token, credential_id}` | `{public_key_options}` | `credential_id` is base64url. `UNKNOWN_CREDENTIAL` 404. |
| `POST /v1/webauthn/register/probe-finish` | `{session_token, credential}` | `204` | `AddPasskeySlot` from the probe's PRF output. `PROBE_FAILED` 400, `NO_PRF` 422, `SLOT_FAILED` 409. |
| `POST /v1/webauthn/credentials/list` | `{session_token}` | `{credentials:[…]}` | Own credentials only. `key_release` clients only. |
| `POST /v1/webauthn/credentials/delete` | `{session_token, credential_id}` | `204` | Owned, foreign and missing ids alike return `204`, so ownership never leaks. Removes the keyring slot **first**, then the credential, under the user's lock. If the credential's slot is the user's **last** keyring slot: `409 LAST_KEY_SLOT` and nothing is deleted (zero slots would make the next login mint a new master key). That never happens in normal operation, since every user's first login is a password login and so a password slot always exists; it protects against legacy or hand-edited data. |
| `GET /v1/keys/{username}` | n/a | `{key_hex}` | `key_release` clients only (`FORBIDDEN` 403). `409 KEY_LOCKED` unless the user has a live key-bearing session **and** the key is unlocked (so an expired session can't release it before the reaper runs). Never logged. |

**Every error code:** `UNAUTHORIZED_CLIENT` 401, `FORBIDDEN` 403, `BAD_REQUEST` 400, `INVALID_CREDENTIALS` 401, `RATE_LIMITED` 429, `INVALID_SESSION` 401, `KEY_LOCKED` 409, `WEBAUTHN_DISABLED` 404, `BAD_CREDENTIAL` 400, `ORIGIN_NOT_ALLOWED` 403, `INVALID_CEREMONY` 401, `INVALID_ASSERTION` 401, `REGISTRATION_FAILED` 400, `UNKNOWN_CREDENTIAL` 404, `PROBE_FAILED` 400, `NO_PRF` 422, `SLOT_FAILED` 409, `LAST_KEY_SLOT` 409, `NOT_FOUND` 404 (unknown `/v1/` path, or a known path with the wrong method), `INTERNAL` 500.

**Ceremony state.** Login ceremonies are keyed by a random id and bound to the client that began them. Registration and probe ceremonies are keyed by the purpose, the client id and a SHA-256 of the session token (never the raw token). Abandoned ceremonies are swept after their 5 min TTL.

### 4.3 Key lifecycle (the invariant)

> A user's master key is unlocked **if and only if** that user has at least one active `key_bearing` session.

That is the strict rule, `keys.lock_on_expiry: true` (the built-in default). Production runs `keys.lock_on_expiry: false` (§4.1). There the key stays unlocked from login until an explicit logout ends the user's last `key_bearing` session (live, or expired but not yet removed by the reaper), or until a restart: expiry never locks it and `/v1/keys` needs no live session.

- **Created:** by a password or PRF login from a `key_release` client that leaves the key in the cache.
- **Ended:** by any of the following, after which the key is locked if no `key_bearing` session remains for that user:
  - explicit logout, also of an **expired** session the reaper (every `session_reaper_interval`, 1 min) hasn't removed yet: it ends that session like a live one, so if no other live `key_bearing` session remains the key is locked, in both modes. Only a session the reaper has already removed locks nothing (the token is unknown by then; the logout is a no-op). With `keys.lock_on_expiry: false` that means a user whose last key-bearing session expired and was reaped keeps the key unlocked until a later logout or a restart;
  - TTL expiry, enforced by a reaper every `session_reaper_interval` (and `/v1/keys` refuses an expired session's key even before the reaper runs), only with `keys.lock_on_expiry: true`;
  - a process restart, which clears everything.
- **Never affected by terminal sessions.**
- **Atomic per user.** The session store runs the keyring calls itself under a per-username lock: unlock-and-create, destroy-and-lock, and reap-and-lock can't interleave for the same user. The lock is per user, not global, so one user's Argon2id unlock never delays another user's login.

This differs from today's behaviour. Today any explicit logout locks the user's key (`webui/auth.go:176-179`), even while another session of that user is still live, and expiry never locks it. Under this rule only the end of the user's last `key_bearing` session locks the key. With `keys.lock_on_expiry: true` expiry locks it too; with the production `false` expiry never locks it, as today. So in production there are two differences from today: logout locks only when it ends the user's last live `key_bearing` session, and logging out an expired session that the reaper hasn't removed yet locks the key when it was the user's last key-bearing one (today expiry and such a logout never lock). Plan C pins both against the real service (its edge table E1 and E2, `TestChar_Logout_LocksKeyOnlyWithTheLastSession`, `TestChar_Logout_AfterExpiryLocksTheKey`).

Tests (Plan A):
- `TestKeyLockInvariant_UnderConcurrentLoginLogout` (with `-race`)
- `TestLogout_LocksKeyOnlyOnLastKeyBearingSession`, `TestLogout_AfterExpiryStillLocksKey`
- `TestExpiry_LocksKeyOnLastKeyBearingSession`, `TestKeys_LockedOnceTheKeyBearingSessionExpired`
- `TestNonKeyReleaseClient_NeverUnlocks`, `TestPRFUnlocker_IgnoresPRFFromVerifyOnlyClient`
- `TestPasswordLogin_NoPasswordSlotIsNotKeyBearing`
- `TestIntrospect_ForeignClientSessionInactive`
- `TestCredentialsDelete_RefusesToRemoveLastKeySlot`

### 4.4 Client behaviour

**Sessions.**
- The app's own cookie holds the `session_token` (host-only, HttpOnly, Secure, SameSite=Lax). Cookie names are app-specific: `miranda_session` and `baby_terminal_session`.
- `SessionValidator` introspects with an in-process cache TTL of 60 s. Logout evicts the entry immediately.
- If the auth service is unreachable and the cache is cold, the app returns `502` and keeps the cookie.

**Keys (Miranda).** `KeyProvider.Get(username)` returns `(key, err)` with three outcomes, and there is no client-side key cache:

| Outcome | Miranda's behaviour |
|---|---|
| key | Injected into the tool call |
| `ErrKeyLocked` | Identical to today's locked behaviour (no key, so the server rejects the call) |
| transport error | The tool call fails with "сервис авторизации недоступен"; it is never dispatched without the key |

### 4.5 Operational consequence and restart order

- A `miranda-auth` restart clears every key. Until someone logs in to Miranda's web UI again, encrypted tools fail in **every** channel: Telegram, voice, HA and scheduled jobs.
- Today the same happens only when Miranda itself restarts. Now `miranda-auth` restarts independently.
- Mitigation for the MVP: deploy `miranda-auth` rarely, separately and announced. Its `deploy.sh` prints a warning: "all users must log in to Miranda again; encrypted tools are unavailable until then".
- A Miranda restart **no longer** clears keys. That is an improvement.

### 4.6 Logging and redaction

- Fields that are never logged: `password`, `session_token`, PRF output, `key_hex`, the client token and WebAuthn bodies. Passwords and session tokens are wrapped in a redacting type at decode (`miranda-diary/internal/secret.String`).
- Every call logs `client`, `username?`, endpoint, result code and duration. The username is logged only once it is verified (a successful login, a live session, a configured user), never the raw `username` field of a failed login: people type passwords into username boxes.

## 5. Migration phases

Each phase ends with `make check` green in the touched repos.

**Phase 1: scaffold `miranda-auth`.** Start from `miranda-service-skeleton`.
- Port `internal/webauthn` and `internal/keyring`, plus bcrypt verify, with their tests; write a new client-bound session store (§4.3).
- Add the per-client middleware, the rate limiter, the reaper, the §4.1 consistency check, the §4.2 handlers and the §4.3 tests.
- Implementation plan: `docs/plans/2026-12-10-miranda-auth-service-plan.md` (Plan A).
- Add `scripts/deploy.sh` (§5.1).

**Phase 2: Miranda behind interfaces, no behaviour change.**
- Introduce `Authenticator`, `SessionValidator`, `PasskeyService` and `KeyProvider`, with local implementations wrapping today's packages.
- Switch `webui`, `httpapi.authorize`, `agent_loop` and `main.go` to them.
- Split `users.Registry` from password auth.
- This is a pure refactor and ships on its own.

**Phase 3: remote implementations.**
- `internal/authclient` implements the interfaces over HTTPS.
- Config `auth: {mode: local|remote, url, token_env, ca_cert}`, default `local`.
- An integration test (`test/integration`) runs Miranda against an in-process `miranda-auth`. It covers password login, PRF login, `KEY_LOCKED`, an auth outage (a tool fails with an explicit error), and httpapi WebSocket auth.

**Phase 4: cutover (manual, on the host).**
0. Rehearse first on a copy of both databases: start a local `miranda-auth` on them with the production `users` and `rp_id`, check that the consistency check passes and a password login unlocks the key, and compare `sqlite3 <db> .schema` with what `miranda-auth` creates on an empty file.
1. Stop Miranda (`systemctl --user stop miranda`). The databases use SQLite's **rollback journal**, not WAL.
2. Copy `data/webauthn.db` and `data/keyring.db` to `~/miranda-auth/data/` (mode `600`), together with `webauthn.db-journal` / `keyring.db-journal` if present (a leftover journal holds an unfinished transaction that SQLite rolls back on the next open). Keep a timestamped **pre-cutover safety copy**. Run `PRAGMA integrity_check` on both copies; each must print `ok`.
3. Write the `miranda-auth` config:
   - every `users.yaml` username with its `password_hash`;
   - `webauthn.rp_id` and `rp_origins` copied from Miranda's `config/webauthn.yaml`;
   - plus `https://baby.<MIRANDA_HOST>` added to `rp_origins` (§6).

   - `storage.require_existing: true`.

   `miranda-auth` listens on `127.0.0.1:8795` (free on the host) with self-signed TLS. It is reached only by local backends, never through Nginx.
4. Deploy and start `miranda-auth` (the deploy script refuses while the databases are missing). The consistency check must pass.
5. Set `auth.mode: remote` in Miranda's config; remove `password_hash` from `users.yaml`. Start Miranda.
6. Smoke test:
   - password login;
   - passkey login with PRF;
   - an encrypted diary tool call from the web UI and from Telegram;
   - the logs WebSocket;
   - adding and deleting a passkey;
   - Google Calendar (a regression check; it doesn't depend on `miranda-auth`).

**Rollback:**
- stop both services;
- copy `miranda-auth`'s **current** DBs back to Miranda, not the pre-cutover copy, so passkeys registered after cutover survive;
- restore `password_hash` in `users.yaml`;
- set `auth.mode: local`.

**Phase 5: cleanup.**
- Remove `local` mode and the moved packages from Miranda. Keep the `Wrap/Unwrap` copy in `internal/oauth2`.
- Update Miranda's `CLAUDE.md`, `docs/adr/encryption.md` and the package docs.
- Add ADR `docs/adr/auth-service.md`.

**Phase 6: the baby terminal** registers as client `baby-terminal` (its spec).

### 5.2 Plan C relay requirements (Miranda's remote client)

Miranda's browser code and its `/api/webauthn/*` routes stay as they are (§3); Miranda's handlers become relays that **translate** between today's browser JSON and the §4.2 API. `miranda-auth` decodes strictly, so the relay must send exactly the §4.2 fields. Verified against `miranda/internal/webui/webauthn.go` and `auth.go` (2026-12-10):

| Browser ↔ Miranda today | Miranda → `miranda-auth` | Translation |
|---|---|---|
| `POST /login` HTML form `username`, `password` → redirect | `POST /v1/login/password {username, password}` | Form fields to JSON; on success set the `miranda_session` cookie from `session_token`. `INVALID_CREDENTIALS` → `/login?error=1` as today; `RATE_LIMITED` → the login page shows "too many attempts, try again in N min" (N from `Retry-After`, rounded up). |
| `POST /api/webauthn/login/begin` (no body) → `{ceremonyId, …assertion options at top level}` | `POST /v1/webauthn/login/begin` → `{challenge_id, public_key_options}` | Flatten `public_key_options` to the top level and rename `challenge_id` → `ceremonyId`. |
| `POST /api/webauthn/login/finish` body = the `PublicKeyCredential` JSON **with a sibling `ceremonyId`** | `POST /v1/webauthn/login/finish {challenge_id, credential}` | Remove `ceremonyId` from the object, send it as `challenge_id`, send the rest as `credential`. Map `INVALID_CEREMONY`/`INVALID_ASSERTION` → 401 as today; `ORIGIN_NOT_ALLOWED` → 403. |
| `POST /api/webauthn/register/begin` (cookie) → creation options at top level | `POST /v1/webauthn/register/begin {session_token}` → `{public_key_options}` | Take `session_token` from the cookie; return `public_key_options` unwrapped. |
| `POST /api/webauthn/register/finish` body = `PublicKeyCredential` JSON **with a sibling `nickname`** | `POST /v1/webauthn/register/finish {session_token, credential, nickname}` | Remove `nickname` from the object into its own field. |
| `POST /api/webauthn/register/probe-begin {credentialId}` → assertion options at top level | `POST /v1/webauthn/register/probe-begin {session_token, credential_id}` → `{public_key_options}` | Rename `credentialId` → `credential_id`; unwrap the response. |
| `POST /api/webauthn/register/probe-finish` body = `PublicKeyCredential` JSON **with a sibling `credentialId`** → `204` | `POST /v1/webauthn/register/probe-finish {session_token, credential}` → `204` | Drop `credentialId` (the assertion names the credential) and send the rest as `credential`. Keep today's status codes (`422` no PRF, `409` slot failure). |
| `GET /api/webauthn/credentials` → **bare JSON array** | `POST /v1/webauthn/credentials/list {session_token}` → `{credentials:[…]}` | Return `credentials` as a bare array. |
| `DELETE /api/webauthn/credentials/{id}` (id in the **path**) → `204` | `POST /v1/webauthn/credentials/delete {session_token, credential_id}` → `204` | Path id → `credential_id`. `LAST_KEY_SLOT` → `409` with a message for the profile screen ("this passkey holds your only key slot"). |

Plan C must cover each row with a relay test.

**Login lockout (new for Miranda, intentional).** Today Miranda has no login rate limit. After cutover all of Miranda's password logins reach `miranda-auth` through the single `miranda` client and without the user's IP, so five wrong passwords for one user lock that user out of Miranda for up to 15 minutes, and 10 failures across all usernames lock every Miranda password login for that window (`per_client_global_max: 10`, lowered from the shipped default of 50 by the owner on 2026-12-11). This is accepted: unknown usernames never count towards a user's limit, passkey login is not rate-limited, and Plan C shows the `429` as "too many attempts, try again in N min".

**Users unknown to Miranda.** If a login succeeds for a user that `miranda-auth` knows but Miranda's own registry does not (a config mismatch), Miranda must immediately log that session out (`POST /v1/logout`) and show the login error, instead of keeping an orphan session (and, for a key-bearing session, an unlocked key) that nothing uses.

### 5.1 `miranda-auth` deploy script (same as the sibling services)

`scripts/deploy.sh` is the skeleton's script, filled in:
- Inputs: `MIRANDA_DEPLOY_HOST` is required. `remote_dir`, `service_name` and `binary_name` are `miranda-auth`.
- Build: cross-compile `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` to `dist/miranda-auth-linux-amd64`.
- Unit: write the `systemd --user` unit (`WorkingDirectory=%h/miranda-auth`, `Restart=on-failure`).
- Install: atomic `.new` → `mv`; `daemon-reload`, `enable --now`, `restart`.
- Checks: the linger check, then `curl -fsSk https://localhost:8795/healthz` with 5 retries; the script exits non-zero on failure.
- Never touches `config/*.yaml`, `.env` or `data/` on the host.
- **Before restarting**, it prints the §4.5 warning and asks for confirmation unless `MIRANDA_AUTH_DEPLOY_YES=1`.

Also part of the repo:
- Makefile targets `build`, `run`, `fmt`, `lint`, `test`, `check`, `tools`, `deploy`.
- `README.md` documents the first deploy (config, `.env` with every client token, the Phase 4 cutover steps).
- The script also refuses to deploy while `data/keyring.db` or `data/webauthn.db` is missing on the host, unless `MIRANDA_AUTH_ALLOW_EMPTY=1`.
- `CLAUDE.md` follows the family shape.

## 6. Passkey origin constraint

Passkeys are bound to `rp_id`. Changing it orphans every passkey and its PRF keyring slot; the password slot still unlocks.

- **Decided (2026-12-09):** the terminal lives at `https://baby.<MIRANDA_HOST>`, a subdomain of Miranda's `rp_id` (`<MIRANDA_HOST>`), so the existing passkeys and their PRF keyring slots work there unchanged. The only change is a new `rp_origins` entry. Cookies are host-only, so the two apps never share or overwrite sessions.
- Alternative (rejected): a sibling subdomain of the parent domain would require changing `rp_id` to the parent domain, meaning every user re-registers their passkeys once.
- Passkeys cannot work on a bare IP origin (LAN IP access). Password login works there.

## 7. Open questions

- Resolved (checked on the host 2026-12-10; the values are not recorded in this repo): Phase 4 copies Miranda's `rp_id` and `rp_origins` and adds `https://baby.<MIRANDA_HOST>`.
- TBD: Persist sessions and keep keys across `miranda-auth` restarts (e.g. keys sealed under a host secret)? Default: no, for parity; §4.5 documents the cost.
- TBD: Password-change flow (doesn't exist today; the keyring's change-password hook is also missing). Out of scope until decided.

## 8. Out of scope

- OAuth2/OIDC, cross-app single sign-on, and shared parent-domain cookies.
- A user database or self-signup. Users remain config-defined, with password hashes in `miranda-auth` and domain fields in Miranda.
- A recovery key for the keyring (unchanged known limitation).
- Changes to `internal/oauth2`.
