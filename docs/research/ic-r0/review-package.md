<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external-review package

**Status:** `SIMULATED`; **external validation: PENDING**.

This page describes the package an independent reviewer can inspect. It is not a
claim that the package has been externally reviewed or validated.

## Manifest

```bash
python3 scripts/ic-r0/build_review_package.py
```

Produces [evidence/review-manifest.json](evidence/review-manifest.json) with each
artifact's path, role, byte size and SHA-256. The manifest is deterministic for a
fixed checkout.

The manifest also includes the research CI workflow and the exported workshop /
domain-pack conformance artifacts, so a reviewer can see the exact checks and evidence.

## Manifest integrity

`check_review_manifest.py` independently rehashes every manifest entry, checks for
duplicate/missing/unsafe paths (absolute, traversal or outside-root), required-artifact coverage, and that every evidence file
(log, screenshot, JSONL, README or JSON; except the circular review/verification files)
every Markdown research document, every audit/test script under `scripts/ic-r0/`, and
every research asset (examples, schemas, TLA/Alloy models, prototype) is included. Artifact:
[evidence/review-manifest-check.json](evidence/review-manifest-check.json).

## Bundle

```bash
python3 scripts/ic-r0/build_review_bundle.py --output /tmp/ic-r0-review.tar.gz
```

The builder writes a deterministic tar.gz with fixed metadata and records its SHA-256
and size in [evidence/review-bundle.json](evidence/review-bundle.json). Current run:
253 entries. The bundle is a convenience artifact, not external validation.

## Reproduce

```bash
python3 scripts/ic-r0/verify_all.py
```

The runner covers deterministic scenarios, IR migration, schema/export/semantic
checks, traceability, acceptance, domain conformance, UI tests and the review manifest.

## What a reviewer should examine

1. **Exit and obligations.** Does exiting preserve open obligations without an admin
   gate, and is the residual obligation intelligible?
2. **Authority inheritance.** Is refusing automatic inheritance after fission/merge
   the right rule, or does it make continuity too brittle?
3. **Collective thresholds.** Without signatures or identity verification, does a
   threshold approval mean anything beyond a recorded model event?
4. **Merge identity.** Is source namespacing an adequate answer to local-ID
   collisions, and what semantic matching remains human-only?
5. **Founder-exit recovery.** Is a collective-threshold replacement of grant/dissolve
   authority an acceptable substitute for a pre-exit succession grant, and who bears the
   risk if the threshold cannot be reached? Is the 32-state model enough, or does S26
   need a TLA+/Alloy model before external review?
6. **Evidence limits.** Which claims are only `SIMULATED`, and what would count as
   external validation?

## Exit criteria

What would count as leaving `EXTERNAL_VALIDATION_PENDING` is defined in
[external-validation-plan.md](external-validation-plan.md). A local green run or a
self-clone does not satisfy it.

## Non-claims

- Not a formal Koinoweave gate.
- Not real-world legal, ethical or operational validation.
- Not a production export or deployable governance API.
- Not external interoperability: Python and JavaScript here are local implementations.
