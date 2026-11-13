#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate the packaged external compiler-submission example."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_compiler_contract  # noqa: E402

EXAMPLE = ROOT / "docs/research/ic-r0/examples/external-compiler-submission.json"
OUT = ROOT / "docs/research/ic-r0/evidence/compiler-submission-reference.json"


def main() -> int:
    submission = json.loads(EXAMPLE.read_text())
    errors = check_compiler_contract.validate_submission(submission)
    broken = copy.deepcopy(submission)
    broken["results"][0]["production_usable"] = True
    negative_rejected = bool(check_compiler_contract.validate_submission(broken))
    checks = {
        "example_accepted": not errors,
        "negative_fixture_rejected": negative_rejected,
        "not_external_validation": submission.get("not_external_validation") is True,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-compiler-submission-reference/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "errors": errors,
                "implementation": submission["implementation"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 compiler submission example OK: accepted; negative rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
