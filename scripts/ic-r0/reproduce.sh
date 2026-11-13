#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "== IC-R0 reproduction =="
python3 --version
echo
python3 scripts/ic-r0/verify_all.py
echo

if command -v reuse >/dev/null 2>&1; then
  reuse lint
else
  echo "reuse not installed; skipping REUSE lint"
fi
echo

echo "== key digests =="
shasum -a 256 \
  docs/research/ic-r0/evidence/ic-r0-evidence.json \
  docs/research/ic-r0/evidence/acceptance.json \
  docs/research/ic-r0/evidence/verification.json \
  docs/research/ic-r0/evidence/review-manifest.json
