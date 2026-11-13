<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 user-study materials

**Status:** `PROTOCOL_ONLY`; no participants or results.

The protocol now has an executable material set under
[user-study-materials/](user-study-materials/):

- consent script;
- facilitator guide;
- task sheet;
- debrief;
- anonymous session-record JSON Schema;
- marked example session record;
- [pre-registered analysis plan](user-study-materials/analysis-plan.md).

`check_user_study_materials.py` requires all seven files, validates the schema (three-level completion and typed critical errors), rejects
PII property names, checks the protocol and task sheet both have seven tasks, checks the
consent script contains voluntariness/stop/anonymity language, checks the debrief keeps
its non-claim, and confirms the protocol still says no participants were recruited.

Result:

```text
IC-R0 user-study materials OK: 7 files, no PII fields, no results
```

Artifact: [evidence/user-study-materials.json](evidence/user-study-materials.json).

## Boundary

Materials make a study executable; they are not a study. Results remain
`EXTERNAL_VALIDATION_PENDING`.
