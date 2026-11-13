<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 operation traceability

**Status:** `PARTIAL_SIMULATION / EXTERNAL_VALIDATION_PENDING`.

The acceptance condition IC0-3 asks whether each simulated operation can be traced to
the rule and authorization assumptions it used. This check is deliberately limited:
it verifies recorded references, not cryptographic signatures or real-world legality.

## What is mapped

For each of 25 operations the machine-readable artifact records:

- event kinds written by the operation;
- the authorization source/precondition;
- the scenarios that exercise it;
- explicit assumptions.

The generator also checks:

- every observed event kind in the evidence is mapped or is the `genesis` meta-event;
- every referenced scenario exists;
- every `resource_borrowed` event has an `authorization` reference;
- every S1–S25 invariant is covered either by a compiler plan step or by an explicit
  non-plan scenario/check mapping; referenced scenarios and check artifacts must exist.

## Command

```bash
python3 scripts/ic-r0/check_traceability.py
```

Result at the checked revision:

```text
IC-R0 traceability OK: 25 operations, 22 observed event kinds, 27 borrow auth refs
```

Artifact: [evidence/traceability.json](evidence/traceability.json).

## Why it remains PARTIAL

The recorded authorization id proves only that the model attached an authority record
to the commitment. It does not prove:

- the authority was signed by the named human;
- the consent record was not forged in reality;
- the action had legal or moral effect;
- an external verifier accepts the trace.

Those remain external-validation and protocol-integration questions, not solved by
this research artifact.
