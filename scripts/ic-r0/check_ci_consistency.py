#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check CI and verification docs agree with the real check count."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import verify_all  # noqa: E402

DOC = ROOT / "docs/research/ic-r0/verification.md"
README = ROOT / "docs/research/ic-r0/README.md"
WORKFLOW = ROOT / ".github/workflows/research-ic-r0.yml"
OUT = ROOT / "docs/research/ic-r0/evidence/ci-consistency.json"


def main() -> int:
    expected = len(verify_all.CHECKS)
    text = DOC.read_text()
    claimed = re.findall(r"IC-R0 verification: (\d+)/\d+ checks passed", text)
    workflow = WORKFLOW.read_text()
    readme = README.read_text()
    checks = {
        "documented_count_matches": bool(claimed) and all(int(value) == expected for value in claimed),
        "readme_count_matches": f"for {expected} checks" in readme,
        "workflow_runs_verify_all": "scripts/ic-r0/verify_all.py" in workflow,
        "workflow_is_research_only": "deploy" not in workflow.lower(),
        "check_count": expected,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-ci-consistency/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "documented_counts": claimed,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print(f"IC-R0 CI consistency OK: docs and workflow match {expected} checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
