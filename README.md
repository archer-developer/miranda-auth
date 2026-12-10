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
   `users` and (to enable passkeys) `webauthn`. Replace the placeholder
   `password_hash` with `./hashpw` output: startup rejects anything that is
   not a bcrypt hash, and any unknown (e.g. misspelled) config key.
2. `cp .env.example .env` and set one random token per client
   (`openssl rand -hex 32`). `.env` is for development; real environment
   variables always win over it.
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
`NOT_FOUND` 404, `INVALID_CREDENTIALS` 401, `RATE_LIMITED` 429 (with
`Retry-After` seconds), `INVALID_SESSION` 401, `KEY_LOCKED` 409,
`WEBAUTHN_DISABLED` 404, `BAD_CREDENTIAL` 400, `ORIGIN_NOT_ALLOWED` 403,
`INVALID_CEREMONY` 401, `INVALID_ASSERTION` 401, `REGISTRATION_FAILED` 400,
`UNKNOWN_CREDENTIAL` 404, `PROBE_FAILED` 400, `NO_PRF` 422, `SLOT_FAILED` 409,
`LAST_KEY_SLOT` 409, `INTERNAL` 500.

## Security notes

### key_release clients are mutually trusted

`GET /v1/keys/{username}` releases a user's master key whenever that user has
a live key-bearing session, and that check is **not scoped to the calling
client**: any `key_release` client can read the key of a user who logged in
through any other client. Only Miranda should have `key_release: true`. Give
it to a second client only if you trust that backend as much as Miranda.
Clients without `key_release` (the baby terminal) can verify identity but
can never unlock, read or manage keys.

### Changing a password in config

A user's password also wraps their master key in a keyring "password slot".
Editing `users[].password_hash` changes what logs in, but the existing slot
still wraps the key under the **old** password: after the change, a password
login succeeds but cannot unlock the key (`key_bearing: false`), and the old
slot still counts toward the `LAST_KEY_SLOT` guard even though it no longer
unwraps. There is no rewrap flow yet. Until there is: either keep the old
password, or change it only for users who also have a working passkey, and
**do not delete that user's passkeys after a password change**. The last
slot would be a password slot that nobody can open, and the key is lost.

### Database file permissions

`data/keyring.db` holds the wrapped master keys and `data/webauthn.db` the
passkey credentials. They must be readable by the service user only: keep the
`data/` directory at `0700` and the files at `0600` (the cutover step below
copies them with `600`). Files the service creates itself may be created
`0644`, so check them after the first start (`chmod 600 data/*.db`) and
exclude `data/` from any world-readable backup.

## Deploy

```bash
MIRANDA_DEPLOY_HOST=<user>@<MIRANDA_HOST> ./scripts/deploy.sh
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
