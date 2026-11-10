<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Fault-injection evidence (G1)

The G1 fault-injection suite lives in `crates/kw-kernel/tests/faults.rs` and is exercised by the
candidate evidence package under `docs/acceptance/records/G0-G1-*/`.

Current cases:

- crash before delivery commit (reservation durable, no receipt);
- crash after commit (receipt and durable outbox survive; re-commit idempotent);
- duplicate bundle import and import-order-invariant preserved conflicts;
- replay detection of a corrupted projection snapshot (no silent repair).

Additional hardware-grade fault injection (power loss at write boundaries, Android process kill,
corrupted database files) is still required for G2A and is tracked in
`docs/acceptance/G2A-plan.md`.
