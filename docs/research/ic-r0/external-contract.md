<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external implementer contract (submission format)

**Status:** `SIMULATION_ONLY`; **no external implementation has been validated**.

This package lets an independent implementation submit results for the shared vector
set without adopting the Python simulator. It is a conformance format, not a claim of
external validation or production interoperability.

## Shared vectors

[domain-pack-vectors.json](domain-pack-vectors.json) contains 8 setup/command/expected
cases for `DP-COMMONS` and `DP-DIGNITY`.

## Submission

```json
{
  "format": "ic-r0-external-submission/0",
  "implementation": "your-implementation-name",
  "scope": "SIMULATION_ONLY",
  "results": [
    {"id": "authorized-borrow", "status": "SIMULATED", "code": null, "packs": ["DP-COMMONS"]}
  ]
}
```

Each result must use the vector `id`; include `status`, `code` and `packs`. All 8
vectors must be present exactly once.

## Check a submission

```bash
python3 scripts/ic-r0/check_external_contract.py --input path/to/submission.json
```

Self-test output is [evidence/external-contract-self-test.json](evidence/external-contract-self-test.json)
with `ACCEPTED` or `REJECTED` and per-vector errors. Acceptance means the submission
matches the local contract; it does **not** validate the implementer, their governance,
their cryptography or real-world behavior.

## Synthetic self-test

```bash
python3 scripts/ic-r0/check_external_contract.py --self-test
```

This builds a synthetic result set from the expected vectors and checks the validator.
It is explicitly labeled `synthetic-reference`, not an external implementation.


## Compiler-plan vectors

`compiler-plan-vectors.json` defines 7 compiler outcomes (complete, missing rule,
unsupported invariant, open/decided conflict, dissolved-with-active-authority,
active-collective-without-authority). Four vector inputs must also
pass the matching IR schema; `missing-exit-rule` is intentionally schema-invalid and is
marked `schema_check: false` in the vector file. An external implementation
may submit:

```json
{
  "format": "ic-r0-compiler-submission/0",
  "implementation": "your-compiler",
  "results": [
    {"id": "complete", "status": "SIMULATION_PLAN_ONLY",
     "production_usable": false, "last_human_decision": false}
  ]
}
```

Check with:

```bash
python3 scripts/ic-r0/check_compiler_contract.py --input compiler.json
```

The synthetic self-test is:

```text
IC-R0 compiler contract OK: 7 vectors
```

## Non-claims

- No third-party implementer has submitted results.
- No external interoperability, security, identity or legal review is established.
- No production authorization or deployment path is created.
