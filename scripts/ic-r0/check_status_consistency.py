#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that the consolidated status matches acceptance and intake evidence."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATUS = ROOT / "docs/research/ic-r0/status.md"
ACCEPTANCE = ROOT / "docs/research/ic-r0/evidence/acceptance.json"
SUBMISSIONS = ROOT / "docs/research/ic-r0/evidence/external-submissions.json"
OUT = ROOT / "docs/research/ic-r0/evidence/status-consistency.json"
DIRECTIONS = [
    "Institution IR",
    "Commons Compiler",
    "Model checking",
    "Commons Laboratory",
    "DP-COMMONS / DP-DIGNITY",
    "Federation & Portability",
]


def main() -> int:
    status = STATUS.read_text()
    acceptance = json.loads(ACCEPTANCE.read_text())
    submissions = json.loads(SUBMISSIONS.read_text())
    checks = {
        "six_directions_listed": all(direction in status for direction in DIRECTIONS),
        "external_pending_stated": "EXTERNAL_VALIDATION_PENDING" in status,
        "no_real_world_claim": "VALIDATED_IN_REAL_WORLD" not in status,
        "acceptance_pending": acceptance["external_validation"] == "PENDING",
        "submissions_pending": submissions["submission_count"] == 0
        and "no external implementation has submitted" in status,
        "no_participants": "no participant has run" in status,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-status-consistency/0",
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
    print("IC-R0 status consistency OK: directions and pending claims match evidence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
