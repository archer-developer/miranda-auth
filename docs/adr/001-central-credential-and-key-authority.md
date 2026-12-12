# ADR 001: miranda-auth is the central credential and key authority

> **Status:** accepted and implemented (2026-12-10 … 2026-12-12); deployed and cut over.
> **Sources:** [extraction plan](../plans/archive/2026-12-09-miranda-auth-extraction-plan.md) §1–§2 (decision summary and threat model), [Plan A](../plans/archive/2026-12-10-miranda-auth-service-plan.md).

## Context

The baby terminal must log in with the same passwords and passkeys as Miranda and use one key store managed from Miranda's UI. Several apps, one household, one authority for credentials and per-user master keys — without turning the household login into an OAuth provider.

## Decision

- **miranda-auth owns credentials and keys**: password hashes (bcrypt), WebAuthn passkeys, the keyring (per-user master keys) and login sessions. Apps keep their own login pages and host-only session cookies.
- **Not OAuth/OIDC, not SSO.** The user logs in to each app separately with the same password and passkeys. No token federation, no redirect flows.
- **Trusted-backend model.** App backends talk to miranda-auth over HTTPS with a **static bearer token per client** — the same pattern Miranda uses for MCP servers. Browsers never talk to miranda-auth directly; backends only relay raw browser payloads.
- **miranda-auth verifies every proof itself**: bcrypt for passwords; WebAuthn assertion (challenge, origin, signature, sign count) for passkeys. A backend can never just assert that a user is authenticated.
- **Per-client permissions.** `key_release: true` (Miranda only) gates keyring unlock, key reads and passkey management. Other clients (the terminal) verify credentials and nothing more; their sessions never affect a key's lock state. Each client has `allowed_origins` (a subset of `rp_origins`); `rp_id` equals Miranda's host so existing passkeys work unchanged, and the terminal lives at `baby.<MIRANDA_HOST>` under the same rp_id.
- **TLS is mandatory**; self-signed is fine on loopback/LAN (the `tlscert` pattern), clients pin the certificate.
- Sessions are in memory (parity with pre-extraction Miranda): a restart loses sessions and unlocked keys.

## Consequences

- A stolen terminal token can never unlock or read keys; a compromised backend cannot fake a login (threat model table in the archived extraction plan §2).
- miranda-auth down → no new logins; Miranda's encrypted MCP tool calls fail explicitly ("auth service unavailable"), never proceed without the key; other features keep working. Within the 60 s introspection cache app sessions still validate; after it apps answer 502, not 401, so users are not logged out.
- `storage.require_existing: true` in production and the startup consistency check protect against minting new master keys over existing encrypted data (see ADR 002).