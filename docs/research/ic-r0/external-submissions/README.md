<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external submissions

Place independent implementation submissions here as `*.json`.

Accepted formats:

- `ic-r0-compiler-submission/0` — compiler-plan contract;
- `ic-r0-external-submission/0` — language-neutral adapter vectors.

`scripts/ic-r0/check_external_submissions.py` validates every file and records the
result in `../evidence/external-submissions.json`. No file is present yet, so
`EXTERNAL_VALIDATION_PENDING` remains true.

Submission does not by itself validate a real community, device, deployment or the
submitter's implementation.
