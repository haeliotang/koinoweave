<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 evidence path hygiene

**Status:** `PACKAGE_ONLY`.

`check_path_hygiene.py` scans every `docs/research/ic-r0/evidence/*.json` file and
rejects host-specific strings:

- `/Users/`
- `/private/`
- `/tmp/`
- `file://`

Result:

```text
IC-R0 path hygiene OK: all evidence JSON files clean
```

The artifact does not record a file count: adding the artifact itself would change it.

Malformed evidence JSON is recorded as a violation (`invalid-json`), not skipped.

Artifact: [evidence/path-hygiene.json](evidence/path-hygiene.json).

## Boundary

The check covers evidence JSON only. Markdown examples may still show a temporary
command-line path such as `/tmp/ic-r0-review.tar.gz`, which is an example, not a
recorded artifact location.
