#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static contract check for the one-command reproduction script."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ic-r0/reproduce.sh"
OUT = ROOT / "docs/research/ic-r0/evidence/reproduce-script.json"


def main() -> int:
    text = SCRIPT.read_text()
    checks = {
        "strict_mode": "set -euo pipefail" in text,
        "checks_python_node": "for command in python3 node" in text
        and 'command -v "$command"' in text,
        "checks_chrome": "REA_CHROME" in text and "missing Chrome/Chromium" in text,
        "runs_verification": "scripts/ic-r0/verify_all.py" in text,
        "runs_reuse": "reuse lint" in text,
        "prints_digests": "shasum -a 256" in text,
        "optional_clean_tree": "IC_R0_CHECK_CLEAN" in text
        and "dirty working tree after reproduction" in text,
        "executable": SCRIPT.stat().st_mode & 0o111 != 0,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-reproduce-script/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2))
        return 1
    print("IC-R0 reproduce script OK: prerequisites, checks and digests present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
