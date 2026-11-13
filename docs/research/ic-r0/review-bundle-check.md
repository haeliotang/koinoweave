<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 review bundle check

**Status:** `PACKAGE_ONLY`.

`check_review_bundle.py` independently rebuilds the deterministic bundle, opens it,
and verifies:

- every `review-manifest.json` artifact plus `review-package.md` and the manifest is
  present;
- no absolute or `..` path appears;
- every entry's bytes equal the current workspace file;
- the `.tar.gz` SHA-256 equals `review-bundle.json` metadata;
- a second independent build is byte-identical (deterministic archive);
- `review-bundle.json` stores a stable basename, not a temporary absolute path.

The check itself (`review-bundle-check.json`) is excluded from the bundle and manifest to
avoid a bundle-hash/check-hash cycle.

Current result:

```text
IC-R0 review bundle check OK: 237 entries, bytes match
```

Artifact: [evidence/review-bundle-check.json](evidence/review-bundle-check.json).

## Boundary

- Byte equality with the workspace does not prove the workspace is correct or
  independently reviewed.
