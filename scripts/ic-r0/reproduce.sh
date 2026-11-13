#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
# Clean source archives have no .git index for REUSE to ignore generated files.
export PYTHONDONTWRITEBYTECODE=1

echo "== IC-R0 reproduction =="
for command in python3 node; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "missing required command: $command" >&2
    exit 2
  fi
done
if [[ -z "${REA_CHROME:-}" ]]; then
  for candidate in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" /usr/bin/google-chrome /usr/bin/chromium /usr/bin/chromium-browser; do
    if [[ -x "$candidate" ]]; then
      export REA_CHROME="$candidate"
      break
    fi
  done
fi
if [[ -z "${REA_CHROME:-}" ]]; then
  echo "missing Chrome/Chromium; set REA_CHROME to a Chromium executable" >&2
  exit 2
fi
python3 --version
node --version
echo "chrome: $REA_CHROME"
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

if [[ "${IC_R0_CHECK_CLEAN:-0}" == "1" ]] \
  && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [[ -n "$(git -C "$ROOT" status --porcelain)" ]]; then
    echo "dirty working tree after reproduction" >&2
    git -C "$ROOT" status --short >&2
    exit 1
  fi
  echo "clean working tree: yes"
fi
