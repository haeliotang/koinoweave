# Fault-injection harness (reserved)

Dedicated Gate G1 fault-injection harness location. Current restart/crash/idempotency evidence is
carried by:

- `crates/kw-kernel/tests/flow.rs` — process restart with replay verification, duplicate bundle
  import, projection tamper, event-chain tamper, insufficient-stock rollback.
- `tests/integration/tests/offline_handoff.rs` — corrupted/missing transport frames and
  fragment-boundary independence.

A production fault harness (power loss at write boundaries, killed processes at each state
transition, corrupted database files, hardware coexistence) is still pending and is required for a
KW-G1 acceptance record.
