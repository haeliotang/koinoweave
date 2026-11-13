<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 compiler submission example

**Status:** `SIMULATION_ONLY`; not an external implementation.

`examples/external-compiler-submission.json` is a complete submission for the seven
compiler-plan vectors. It is deliberately labeled
`implementation: "reference-submission-example"` and
`not_external_validation: true`.

`check_compiler_submission_reference.py` validates it against the same contract used for
third-party submissions and confirms a mutated submission is rejected.

Result:

```text
IC-R0 compiler submission example OK: accepted; negative rejected
```

Artifact: [evidence/compiler-submission-reference.json](evidence/compiler-submission-reference.json).

## Boundary

This shows the submission format is writable and validated. It is not an external
implementation and does not reduce `EXTERNAL_VALIDATION_PENDING`.
