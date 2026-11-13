#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit compiler plans for open, decided and invalid conflicts."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

FIXTURE = ROOT / "docs/research/ic-r0/examples/conflict.ir.json"
OUT = ROOT / "docs/research/ic-r0/evidence/compiler-conflicts.json"


def main() -> int:
    document = json.loads(FIXTURE.read_text())
    open_doc = copy.deepcopy(document)
    open_doc["conflicts"][0] = {
        "resource": "drill",
        "branches": ["left", "right"],
        "resolution": "OPEN_CONFLICT",
    }
    invalid_doc = copy.deepcopy(document)
    invalid_doc["conflicts"][0]["resolution"] = "AUTO_MERGED"

    open_plan = ic_r0.compile_institution(open_doc)
    decided_plan = ic_r0.compile_institution(document)
    invalid_plan = ic_r0.compile_institution(invalid_doc)
    checks = {
        "open_status_plan_only": open_plan["status"] == "SIMULATION_PLAN_ONLY",
        "open_requires_human_decision": open_plan["plan"][-1]["human_decision_required"] is True,
        "decided_needs_no_new_decision": decided_plan["plan"][-1]["human_decision_required"] is False,
        "invalid_conflict_rejected": invalid_plan["status"] == "REQUIRES_HUMAN_DECISION",
        "no_auto_resolution_step": all(
            "auto" not in step.get("step", "") for step in open_plan["plan"]
        ),
        "production_usable_false": open_plan["production_usable"] is False,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-compiler-conflicts/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "open_plan_last_step": open_plan["plan"][-1],
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 compiler conflicts OK: open/decided/invalid plans distinct")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
