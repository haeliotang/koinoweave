# Adversarial fixtures (reserved)

This directory is reserved for the Gate G4/G5 adversarial corpus: forged capabilities,
receipt-level fabrications, cross-device double-spend bundles, corrupted framing, and
authority-conflict scenarios.

Current adversarial coverage is implemented as executable tests, not static fixtures:

- `crates/kw-kernel/tests/flow.rs` — tampered receipt rejection, offline double-spend
  reconciliation, projection/chain tamper detection, policy/trust rejections, witness shortfall.
- `crates/kw-contract/tests/fixtures.rs` — 28 negative KW-001/KW-002 fixtures (schema, canonical,
  signature, version, algorithm, witness-duplication).
- `tests/integration/tests/offline_handoff.rs` — corrupted KW-003 frame, missing frame, and
  frame-boundary independence.

Do not treat a test pass here as a gate record; see `docs/acceptance/gates.md`.
