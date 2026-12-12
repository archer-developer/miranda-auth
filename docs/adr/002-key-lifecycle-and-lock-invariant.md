# ADR 002: key lifecycle and the lock invariant

> **Status:** accepted and implemented (2026-12-10 … 2026-12-12); production runs `keys.lock_on_expiry: false`.
> **Sources:** [extraction plan](../plans/archive/2026-12-09-miranda-auth-extraction-plan.md) §4.1, §4.3; owner decision 2026-12-11 (Plan C, edge E2); [Plan A](../plans/archive/2026-12-10-miranda-auth-service-plan.md) contract A-7/A-8.

## Context

Per-user master keys unlock at login and must lock again predictably. Miranda's voice, Telegram, HA and scheduled turns use keys without a web session, so the pre-extraction rule ("any logout locks; expiry never locks") had to be preserved in production while making the invariant explicit and race-free.

## Decision

- Every session records its client and a **`key_bearing`** flag: true iff the login's unlock attempt left the user's key in the cache. Only `key_release` clients attempt unlocks; terminal sessions are never key-bearing.
- **Strict mode** (`keys.lock_on_expiry: true`, the code default): a user's key is unlocked **iff** the user has at least one active key-bearing session; expiry locks, and `/v1/keys` requires a live key-bearing session.
- **Production mode** (`keys.lock_on_expiry: false`): expiry never locks; `/v1/keys` needs only an unlocked key, so voice/Telegram/HA/scheduled jobs keep access until logout or restart — today's behaviour.
- **Logout rule (both modes, owner decision 2026-12-11, E2):** logout locks the key iff it ends the user's **last** key-bearing session — including an *expired* session the reaper has not removed yet. A session the reaper already removed is unknown; its logout locks nothing. Logout is idempotent.
- **Atomic per user:** the session store runs keyring calls under a per-username lock; unlock-and-create, destroy-and-lock and reap-and-lock cannot interleave for one user. The lock is per user, not global (one user's Argon2id unlock never delays another's login).
- **Last-slot guard:** deleting a passkey never removes the user's last keyring slot (`409 LAST_KEY_SLOT`) — zero slots would make the next login mint a new master key.
- **`storage.require_existing: true` (production):** refuse to start without both database files; an empty `keyring.db` would silently strand everything encrypted under the old key. The deploy script refuses such a host too.
- **Startup consistency check (fatal):** keyring slots or passkey credentials referencing users missing from `users[]` refuse startup (wrapped keys are AAD-bound to the username). Handle-only rows and foreign-`rp_id` passkeys are warnings.

## Consequences

- Differs from pre-extraction Miranda in two production ways: logout locks only on the last key-bearing session, and logging out an expired-but-unreaped session can lock. Both are pinned by characterization tests (Plan C edges E1/E2).
- A restart loses all sessions and unlocked keys; users log in again (accepted parity, extraction plan §4.5).