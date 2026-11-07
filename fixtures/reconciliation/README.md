# Reconciliation fixtures (reserved)

Reserved for Gate G4: deterministic reconciliation scenarios with an authority-simulation record,
including over-quantity, over-use, duplicate operation, time anomaly, witness shortfall, unknown
capability and resource mismatch.

Executable equivalents currently live in `crates/kw-kernel/tests/flow.rs` and
`crates/kw-settlement/tests.rs`. No final settlement is claimed: reconciliation output is
provisional and conflicts are preserved, never auto-resolved.
