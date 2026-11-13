#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify offline conflict records survive v1 export/import unchanged."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/conflict-roundtrip.json"


def main() -> int:
    seed = 20261114
    institution = ic_r0.base_workshop(seed)
    left = copy.deepcopy(institution)
    right = copy.deepcopy(institution)
    left.borrow("bob", "drill")
    right.borrow("carla", "drill")
    conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    left.conflicts.append(conflict)
    left.emit("partition_merged", "system", conflict=conflict)
    document = ic_r0.export_ir(left)
    errors = check_ir_semantics.check(document)
    restored = ic_r0.import_ir(document, seed)

    decided = copy.deepcopy(institution)
    decided_left = copy.deepcopy(decided)
    decided_right = copy.deepcopy(decided)
    decided_left.borrow("bob", "drill")
    decided_right.borrow("carla", "drill")
    decided_conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    decided_left.conflicts.append(decided_conflict)
    decided_left.emit("partition_merged", "system", conflict=copy.deepcopy(decided_conflict))
    decided_left.resolve_conflict("alice", "drill", "adopt_left", "left branch held a prior receipt")
    decided_document = ic_r0.export_ir(decided_left)
    decided_errors = check_ir_semantics.check(decided_document)
    decided_restored = ic_r0.import_ir(decided_document, seed)

    open_compiled = ic_r0.compile_institution(document)
    decided_compiled = ic_r0.compile_institution(decided_document)
    checks = {
        "open_conflict_requires_human_decision": open_compiled["plan"][-1]["human_decision_required"] is True,
        "decided_conflict_needs_no_new_decision": decided_compiled["plan"][-1]["human_decision_required"] is False,
        "decision_recorded": decided_document["conflicts"][0]["resolution"] == "RESOLVED_BY_DECISION",
        "decision_semantic_audit_ok": not decided_errors,
        "decision_import_preserved": decided_restored.conflicts[0]["decision"] == "adopt_left",
        "decision_rationale_preserved": bool(decided_restored.conflicts[0]["rationale"]),
        "export_contains_conflict": document.get("conflicts") == [conflict],
        "semantic_audit_ok": not errors,
        "import_preserves_conflict": restored.conflicts == [conflict],
        "resource_remains_borrowed": restored.resources["drill"].status == "borrowed",
        "no_silent_resolution": restored.conflicts[0]["resolution"] == "OPEN_CONFLICT",
    }
    document_out = {
        "format": "ic-r0-conflict-roundtrip/0",
        "status": "OK" if all(checks.values()) else "FAILED",
        "checks": checks,
        "errors": errors,
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document_out, indent=2, sort_keys=True) + "\n")
    if not all(checks.values()):
        print(json.dumps(document_out, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 conflict roundtrip OK: open conflict and human decision preserved through v1 IR")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
