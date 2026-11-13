<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external submission intake

**Status:** `EXTERNAL_VALIDATION_PENDING`.

Independent implementations can place `*.json` submissions in
[external-submissions/](external-submissions/). Accepted formats:

- `ic-r0-compiler-submission/0` for compiler plans;
- `ic-r0-external-submission/0` for adapter vectors.

`check_external_submissions.py` validates every submission and writes
[evidence/external-submissions.json](evidence/external-submissions.json).

Current result:

```text
IC-R0 external submissions: 0 valid; EXTERNAL_VALIDATION_PENDING=True
```

## Boundary

An accepted submission is not independent validation of a real community, device,
deployment or the submitter's implementation. `external_validation` stays false.
