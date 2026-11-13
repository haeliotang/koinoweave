<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Institutional Portability (research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

The portability experiment asks whether a community's state can move to another
runtime without inventing consent, authority or obligations. It is a research
snapshot format, not a Koinoweave export or a signed transferable record.

## Snapshot

A snapshot contains:

- `format = ic-r0-snapshot/0`;
- the complete event trace;
- the resulting state;
- `state_digest`, `trace_digest` and a combined `digest`;
- `scope = SIMULATION_ONLY`.

## Import

`import_snapshot`:

1. checks the format;
2. recomputes the combined digest and rejects a mismatch with
   `BLOCKED_CORRUPT_IMPORT`;
3. rebuilds state by replaying the event trace;
4. rejects if the replayed state hash differs from the snapshot state digest;
5. returns the reconstructed institution.

No consent record is synthesized during import. A tampered event fails before an
institution can be accepted.

## Scenario

`portability_migration`:

- Bob borrows a drill and exits while the obligation is open;
- Carla records a dispute;
- export/import preserves the exited member, open obligation, dispute and Dan's
  private ladder;
- a tampered snapshot is rejected with `BLOCKED_CORRUPT_IMPORT`.

## Limits

- The digest provides integrity checking, not cryptographic authenticity.
- There is no encryption, key binding, remote attestation or real media durability.
- Importing does not grant the new runtime the authority to act; that is a future
  governance/authorization design question.
- The experiment does not establish cross-project portability or real user trust.
