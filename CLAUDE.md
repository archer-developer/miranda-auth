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
- `.env` is read from the working directory; it holds the client tokens
  locally and on the host (`~/miranda-auth/.env`, mode 600), and real
  environment variables win over it;
- `fmt.Errorf("<pkg>: <what>: %w")` error wrapping;
- plain `net/http`;
- manual wiring in `main.go`;
- testify;
- `make check` before every commit.

Never put real host names, IPs or paths in tracked files; use placeholders
such as `<MIRANDA_HOST>`.

## Architecture

```
Miranda backend ──┐  HTTPS + per-client bearer
Terminal backend ─┴──────────▶ internal/api ──▶ users (bcrypt)
                                     │      ──▶ webauthn (go-webauthn, webauthn.db)
                                     │      ──▶ keyring (master keys, keyring.db)
                                     └──────▶ sessions (in memory) + ratelimit
```

- **Key-lock invariant:** a user's key is unlocked iff they have ≥1 live
  key-bearing session. That is the strict mode, `keys.lock_on_expiry: true`
  (the built-in default, which the tests assume). Production's
  `config.yaml.dist` sets `false` (key retention, for Miranda's
  session-less channels): expiry never locks, only logout of the last live
  key-bearing session or a restart does, so the invariant weakens to "a
  live key-bearing session implies an unlocked key".
  - Only `key_release` clients create key-bearing sessions, and only when
    the unlock succeeds.
  - The session store runs the keyring calls itself, under a per-user lock:
    `CreateWithUnlock` unlocks and inserts, `Destroy` (logout) and `Reap`
    (expiry, via `RunReaper`) delete and lock. Never split these again.
  - `CreateWithUnlock` first reaps the user's expired sessions (lock
    callback from `sessions.WithLockCallback`), so a login that unlocks
    nothing can't adopt a key an expired session left in the cache.
  - Two lock callbacks, never merge them: the expiry one (reaper +
    `WithLockCallback`, built by `expiryLock` in `cmd/miranda-auth`, a
    no-op when `lock_on_expiry` is false) and the logout one (passed to
    `Destroy` by `handleLogout`, always locks). `sessions` knows nothing
    about config.
  - `WithUserLock` is not reentrant: inside its callback never call
    `CreateWithUnlock`/`Destroy`/`Reap`/`WithUserLock` for the same user.
  - `key_bearing` is "the key is in the cache after the unlock attempt",
    never "the unlock call returned nil".
  - `/v1/keys` also requires a live key-bearing session, so an expired one
    can't release the key before the reaper runs; skipped when
    `api.Deps.RetainKeysAfterExpiry` (= `!keys.lock_on_expiry`), where only
    an unlocked key is needed. That check is not client-scoped:
    `key_release` clients are mutually trusted.
- **Never strand a master key:** passkey deletion refuses to remove a user's
  last keyring slot (`LAST_KEY_SLOT`), and `storage.require_existing`
  refuses to start on a missing database. Zero slots means the next login
  mints a new key. A password change in config leaves a stale password slot
  that still counts for this guard (see README).
- **Client binding:** sessions are bound to the creating client, and so are
  passkey ceremonies (login: `BeginDiscoverableLoginFor` /
  `FinishDiscoverableLoginFor` only, never the unbound variants;
  registration and probe: `ceremonyKey`, which hashes the session token and
  never starts with `login:`). Ceremonies must originate from the client's
  own `allowed_origins` (`webauthn.AssertionOrigin`/`AttestationOrigin`),
  checked before the ceremony is consumed.
- **Rate limit:** `Allow` reserves an attempt; every allowed attempt ends in
  exactly one `Fail` or `Succeed` (settle in a deferred call). Log a
  username only after it is verified (`noteUser`).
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

`MIRANDA_DEPLOY_HOST=<user>@<MIRANDA_HOST> ./scripts/deploy.sh`. A restart
locks every key (in-memory sessions and keys), so the script asks for
confirmation.

## What's deliberately not here

- Docker, CI, an HTTP framework, a DI container, a mocking framework (family-wide).
- OAuth2/OIDC or cross-app single sign-on: clients are trusted backends with static tokens.
- Persistent sessions: restart = everyone logs in again (parity with Miranda).
- A user database or self-signup: users are config-defined.
- A keyring recovery key or password-change/rewrap flow (known limitation, open question).
