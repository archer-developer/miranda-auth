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
2. `cp .env.example .env`, `chmod 600 .env`, and set one random token per
   client (`openssl rand -hex 32`). The service reads `.env` from its
   working directory: the repo root locally, `~/miranda-auth` on the host
   (the systemd unit's `WorkingDirectory`; see First deploy). On the host
   it is where the client tokens live. Real environment variables always
   win over it.
3. Give each client backend its token and `data/tls/cert.pem` (created on
   first start) to pin.
4. Decide `keys.lock_on_expiry` (built-in default `true`; the template sets
   `false`). `true` locks a user's master key when their last key-bearing
   session ends by logout **or expiry**, and `GET /v1/keys` needs a live
   key-bearing session. `false` keeps Miranda's behaviour before the
   extraction, which its voice, Telegram, Home Assistant and scheduled
   channels need (they have no browser session of their own): expiry never
   locks the key, the reaper only removes expired sessions, and
   `GET /v1/keys` releases any unlocked key. See Security notes.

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
| `POST /v1/logout` | any client | end a session; locks the key after the last live key-bearing session (in both `keys.lock_on_expiry` modes) |
| `POST /v1/webauthn/register/*`, `/credentials/*` | key_release | passkey management; delete is `204` |
| `GET /v1/keys/{username}` | key_release | `{key_hex}`, or `409 KEY_LOCKED` when the key is locked or (with `keys.lock_on_expiry: true`) no live key-bearing session exists |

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
a live key-bearing session (or, with `keys.lock_on_expiry: false`, whenever
the key is unlocked), and that check is **not scoped to the calling
client**: any `key_release` client can read the key of a user who logged in
through any other client. Only Miranda should have `key_release: true`. Give
it to a second client only if you trust that backend as much as Miranda.
Clients without `key_release` (the baby terminal) can verify identity but
can never unlock, read or manage keys.

### Key retention (`keys.lock_on_expiry: false`)

With the template's `false`, a session's expiry no longer locks the user's
master key: it stays in memory and `GET /v1/keys` releases it to any
`key_release` client until an explicit logout ends the user's last live
key-bearing session, or the service restarts. That is Miranda's behaviour
before the extraction and the same risk Miranda's encryption ADR already
accepts; it is what lets voice, Telegram, Home Assistant and scheduled jobs
keep using encrypted tools (the diary) without a browser session.

Edge case: once **all** of a user's key-bearing sessions have expired, no
logout can lock the key any more (there is no session left to end). The key
stays unlocked until a restart, or until the user logs in again and then logs
out. Set `true` for the strict rule: the key locks on expiry as well.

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
passkey credentials. They must be readable by the service user only: on every
start the service sets the directory holding them to `0700` and both files to
`0600` (the cutover step below also copies them with `600`). Exclude `data/`
from any world-readable backup.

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
§5, Phase 4). This section covers Phase 4 steps 0–4; steps 5–6 (Miranda in
remote mode, the smoke test) belong to Plan C. Placeholders: `<MIRANDA_HOST>`
is Miranda's host name (its WebAuthn `rp_id`), `<user>@<MIRANDA_HOST>` the
SSH login. The commands assume Miranda's databases are in `~/miranda/data/`;
use the paths from Miranda's `storage` config if they differ. This service
lives in `~/miranda-auth` (the deploy script's `remote_dir`). Do it in this
order:

1. **Rehearse on a copy first.** Copy both databases to a scratch directory,
   start a local miranda-auth on them with the production `users` and
   `webauthn.rp_id`, and check that startup passes the consistency check and
   that a password login unlocks the key. Compare the schemas
   (`sqlite3 <db> .schema`) with what this repo's stores create on an empty
   file; they must match.

2. **Write the host config** `~/miranda-auth/config/config.yaml`, starting
   from `config/config.yaml.dist`:
   - `storage.require_existing: true`.
   - `users`: every user in Miranda's `config/users.yaml`. Copy **only**
     `username`, `password_hash` and `full_name`. Miranda's other per-user
     keys (`avatar`, `ha_user_id`, `telegram_name`, `language`, ...) are
     unknown here, and the strict config loader refuses to start on any
     unknown key. Every user that owns keyring or passkey rows must be
     listed, or startup refuses.
   - `webauthn`, spelled out:

     ```yaml
     webauthn:
       enabled: true
       rp_id: "<MIRANDA_HOST>"            # exactly the rp_id in Miranda's config/webauthn.yaml
       rp_display_name: "Miranda"
       rp_origins:
         - "https://<MIRANDA_HOST>"       # every origin in Miranda's rp_origins
         - "https://baby.<MIRANDA_HOST>"  # the baby terminal (extraction plan §6)
     ```

     A different `rp_id` orphans every passkey and its keyring slot. With
     `enabled: false` passkey login is off; startup logs a WARN when the
     webauthn database holds passkeys while webauthn is disabled.
   - `clients`: `miranda` (`key_release: true`,
     `allowed_origins: ["https://<MIRANDA_HOST>"]`) and `baby-terminal`
     (`allowed_origins: ["https://baby.<MIRANDA_HOST>"]`). Every allowed
     origin must also be in `webauthn.rp_origins`.

3. **Create the host `.env`** with every client's token. The service reads
   `.env` from its working directory, and the systemd unit sets that to
   `~/miranda-auth`, so the file is `~/miranda-auth/.env`. The unit sets no
   environment of its own: this file is where the tokens come from.

   ```bash
   ssh <user>@<MIRANDA_HOST>
   mkdir -p ~/miranda-auth && cd ~/miranda-auth
   (umask 077 && cat > .env <<EOF
   MIRANDA_AUTH_CLIENT_TOKEN_MIRANDA=$(openssl rand -hex 32)
   MIRANDA_AUTH_CLIENT_TOKEN_BABY_TERMINAL=$(openssl rand -hex 32)
   EOF
   )
   chmod 600 .env
   ```

   Every client in `clients` needs a non-empty token of its own, or the
   service refuses to start. That includes `baby-terminal` before the
   terminal exists: generate its token now and hand it to the terminal
   later, or leave the `baby-terminal` entry out of `clients` until then.
   Miranda gets its token in Plan C.

4. **Stop Miranda** (`systemctl --user stop miranda`), so nothing writes to
   the databases while they are copied.

5. **Keep a timestamped pre-cutover safety copy** of Miranda's databases,
   journals included, and keep it after the cutover:

   ```bash
   ts="$(date +%Y%m%d-%H%M%S)"
   mkdir -m 700 ~/miranda-precutover-"$ts"
   cp -p ~/miranda/data/keyring.db* ~/miranda/data/webauthn.db* ~/miranda-precutover-"$ts"/
   ```

6. **Copy the databases with their journals.** They use SQLite's rollback
   journal, not WAL: copy `keyring.db` and `webauthn.db` and, if present,
   `keyring.db-journal` and `webauthn.db-journal` (a leftover journal holds
   an unfinished transaction that SQLite rolls back on the next open; the
   database without it can be corrupt). Copy into `~/miranda-auth/data/`
   with mode `600`:

   ```bash
   mkdir -p -m 700 ~/miranda-auth/data
   for f in keyring.db webauthn.db keyring.db-journal webauthn.db-journal; do
     if [ -f ~/miranda/data/"$f" ]; then install -m 600 ~/miranda/data/"$f" ~/miranda-auth/data/; fi
   done
   ```

7. **Check integrity:** `sqlite3 ~/miranda-auth/data/keyring.db 'PRAGMA integrity_check'`
   and the same for `webauthn.db`; both must print `ok`.

8. **Deploy** from your machine with
   `MIRANDA_DEPLOY_HOST=<user>@<MIRANDA_HOST> ./scripts/deploy.sh`. Startup
   must pass the consistency check: `journalctl --user -u miranda-auth`
   shows `miranda-auth ready`, and any WARN line deserves a look.

9. **Verify that a password login unlocks the key**, directly against the
   API on the host, with the `miranda` client token:

   ```bash
   cd ~/miranda-auth
   tok="$(grep '^MIRANDA_AUTH_CLIENT_TOKEN_MIRANDA=' .env | cut -d= -f2-)"
   read -rs -p 'password: ' pw; echo
   curl -sk -H "Authorization: Bearer $tok" --data-binary @- \
     https://127.0.0.1:8795/v1/login/password <<EOF
   {"username":"<USERNAME>","password":"$pw"}
   EOF
   ```

   (The heredoc keeps the password off the command line. A password with
   `"` or `\` needs JSON escaping.) The response must contain
   `"key_bearing":true`. If it says `false`, the password slot did not
   unwrap: stop here and find out why before Plan C.

   Then log that session out again, using the `session_token` from the
   response:

   ```bash
   curl -sk -H "Authorization: Bearer $tok" --data-binary @- \
     https://127.0.0.1:8795/v1/logout <<EOF
   {"session_token":"<SESSION_TOKEN>"}
   EOF
   unset tok pw
   ```

   It prints `{}` and locks the key again. That is expected: after Plan C,
   the first real login through Miranda unlocks it.

> **Do not restart Miranda in local auth mode after the copy.** From now on
> `~/miranda-auth/data/` is the only live copy of the keys and passkeys.
> Miranda in local mode would open its own old copy, and anything it writes
> there (a passkey, a key slot) is lost at the next copy in either
> direction. Miranda stays stopped until Plan C's remote mode is in place:
> extraction plan Phase 4 steps 5–6 (`auth.mode: remote`, `password_hash`
> removed from Miranda's `users.yaml`, start Miranda, the smoke test).

### Rollback

Rollback copies miranda-auth's **current** databases back to Miranda, not
the pre-cutover copy, so passkeys registered after the cutover survive. The
pre-cutover copy is only the last resort if the current files are damaged.

1. **Stop both services**, so neither has the files open during the copy:
   `systemctl --user stop miranda miranda-auth`.
2. **Copy the current databases back, with their journals.** Remove
   Miranda's own journals first: a journal next to a database it does not
   belong to would be rolled into it on the next open.

   ```bash
   ts="$(date +%Y%m%d-%H%M%S)"
   mkdir -m 700 ~/miranda-before-rollback-"$ts"
   cp -p ~/miranda/data/keyring.db* ~/miranda/data/webauthn.db* ~/miranda-before-rollback-"$ts"/
   rm -f ~/miranda/data/keyring.db-journal ~/miranda/data/webauthn.db-journal
   for f in keyring.db webauthn.db keyring.db-journal webauthn.db-journal; do
     if [ -f ~/miranda-auth/data/"$f" ]; then install -m 600 ~/miranda-auth/data/"$f" ~/miranda/data/; fi
   done
   sqlite3 ~/miranda/data/keyring.db 'PRAGMA integrity_check'   # must print ok
   sqlite3 ~/miranda/data/webauthn.db 'PRAGMA integrity_check'  # must print ok
   ```

3. In Miranda's config restore `password_hash` in `users.yaml` and set
   `auth.mode: local`.
4. Start Miranda only (`systemctl --user start miranda`) and keep
   miranda-auth stopped (`systemctl --user disable miranda-auth`), so the
   two copies cannot diverge again.
