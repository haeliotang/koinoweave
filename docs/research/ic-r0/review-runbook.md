<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external-review runbook

**Status:** `PACKAGE_ONLY`. This is a reproducibility aid, not validation.

## Prerequisites

- Python 3 and Node.js 24;
- Chrome or Chromium for the keyboard E2E, selected by `REA_CHROME` or a standard path;
- optional: `reuse` for license lint.

`reproduce.sh` checks Python, Node and Chrome before running and fails with a clear
message instead of a downstream UI error.

## One command

From the repository root:

```bash
bash scripts/ic-r0/reproduce.sh
```

It prints the Python version, runs all verification checks, runs `reuse lint` when
available, and prints key evidence digests.

For a stricter run that also fails if reproduction leaves a dirty worktree:

```bash
IC_R0_CHECK_CLEAN=1 bash scripts/ic-r0/reproduce.sh
```

Expected headline:

```text
IC-R0 verification: 66/66 checks passed
```

## Portability

Two distribution shapes were tested and are recorded in
[portability.md](portability.md):

- clean clone with `.git`;
- source archive without `.git`.

A source archive has no base ref, so the branch-scope audit records `SKIPPED` rather
than claiming a clean audit. Both shapes still require Python, Node and Chrome.

## Manual steps

```bash
python3 scripts/ic-r0/verify_all.py
reuse lint
python3 scripts/ic-r0/check_review_manifest.py
python3 scripts/ic-r0/check_review_bundle.py
```

These steps were run from a clean clone: `verify_all` passed 66/66, the manifest
reported 252 artifacts, the bundle check reported 253 entries, REUSE passed, and the
worktree stayed clean.

## Compare

- `evidence/review-manifest.json` is the authoritative list and digest for every
  packaged artifact.
- `evidence/review-bundle.json` pins the deterministic `.tar.gz` hash.
- `evidence/review-bundle-check.json` records an independent entry/byte check.

## Boundary

Reproduction shows the checks are deterministic and self-consistent. It does not
establish real-world, legal, ethical or deployment validity, and it is not an
independent review.
