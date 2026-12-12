# ADR 003: login rate limiting per (username, client)

> **Status:** accepted and implemented (2026-12-10 … 2026-12-12); production values set at cutover (owner decision 2026-12-11).
> **Sources:** [extraction plan](../plans/archive/2026-12-09-miranda-auth-extraction-plan.md) §2, §4.1; [Plan A](../plans/archive/2026-12-10-miranda-auth-service-plan.md) contract A-12.

## Context

Several apps share one credential store. Brute force through one client (e.g. a compromised or noisy terminal) must never lock the owner out of another (Miranda).

## Decision

- The failure counter is keyed per **(username, client)** and counts only configured usernames.
- A **per-client global cap** counts every failure through that client, known username or not.
- Production values: `login_rate_limit: { max_failures: 5, window: 15m, per_client_global_max: 10 }`.
- Attempts are **reserved atomically**, so parallel guesses cannot exceed the limit.
- A blocked login answers `429 RATE_LIMITED` with `Retry-After` (seconds).

## Consequences

- Failures through the terminal never block Miranda logins for the same user, and vice versa.
- Unknown-username spraying still hits the per-client global cap.
- The limit is in memory: a restart clears counters (accepted, same parity as sessions).