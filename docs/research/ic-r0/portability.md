<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 package portability

**Status:** `PACKAGE_ONLY`; local reproduction aid, not external validation.

Two distribution shapes were tested from the same branch commit.

## Clean clone

```bash
git clone --branch research/ic-r0 . /tmp/ic-r0-portability
cd /tmp/ic-r0-portability
bash scripts/ic-r0/reproduce.sh
```

Result: `66/66` checks, REUSE compliant, working tree clean.

This caught a real bug: the branch-scope artifact used to record `main` versus
`origin/main`, so a clone without a local `main` rewrote it. The artifact now records
only the stable `merge_base`.

## Source archive without `.git`

```bash
git archive research/ic-r0 --format=tar.gz --prefix=ic-r0-src/ -o /tmp/ic-r0-src.tar.gz
mkdir -p /tmp/ic-r0-archive && tar -xzf /tmp/ic-r0-src.tar.gz -C /tmp/ic-r0-archive
cd /tmp/ic-r0-archive/ic-r0-src
bash scripts/ic-r0/reproduce.sh
```

Result: `66/66` checks and REUSE compliant.

This caught a second real bug: without a `.git` index, REUSE no longer ignored
generated `__pycache__`, so the run failed. `reproduce.sh` now exports
`PYTHONDONTWRITEBYTECODE=1`.

## Boundary

- A clean clone has `.git`, so the branch-scope audit can run normally.
- A source archive has no base ref; the branch-scope audit records `SKIPPED` rather
  than claiming a clean audit.
- Reproducibility here is local evidence, not independent validation.
