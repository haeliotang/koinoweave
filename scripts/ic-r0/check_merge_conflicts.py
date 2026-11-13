#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression: merge must preserve offline conflicts from both institutions."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/merge-conflicts.json"
SEED = 20261114


def main() -> int:
    left = ic_r0.base_workshop(SEED)
    right = ic_r0.peer_workshop(SEED)
    left.borrow("bob", "drill")
    right.borrow("frank", "kiln")
    left_conflict = {"resource": "drill", "branches": ["left-a", "left-b"], "resolution": "OPEN_CONFLICT"}
    right_conflict = {"resource": "kiln", "branches": ["right-a", "right-b"], "resolution": "OPEN_CONFLICT"}
    left.propose_collective("alice", "cg-left", "bob", ["alice", "bob", "carla"], 2, "borrow", "saw")
    left.approve_collective("alice", "cg-left")
    left.approve_collective("bob", "cg-left")
    left.exit_member("bob", "bob")
    right.propose_collective("frank", "cg-right", "grace", ["frank", "grace", "judy"], 2, "borrow", "kiln")
    right.approve_collective("frank", "cg-right")
    right.approve_collective("grace", "cg-right")
    left.conflicts.append(left_conflict)
    left.emit("partition_merged", "system", conflict=dict(left_conflict))
    right.conflicts.append(right_conflict)
    right.emit("partition_merged", "system", conflict=dict(right_conflict))
    consents = {
        member.id
        for source in (left, right)
        for member in source.members.values()
        if member.status == "active"
    }
    merged = ic_r0.merge_institutions(
        left,
        right,
        SEED,
        consents,
        bootstrap_grants=[
            {"id": "merge-conflict-alice-saw", "holder": "alice", "action": "borrow", "resource": "saw"},
        ],
    )
    document = ic_r0.export_ir(merged)
    errors = check_ir_semantics.check(document)
    plan = ic_r0.compile_institution(document)
    imported = ic_r0.import_ir(document, SEED)
    snapshot_restored = ic_r0.import_snapshot(ic_r0.export_snapshot(merged), SEED)
    checks = {
        "both_conflicts_in_state": merged.conflicts == [left_conflict, right_conflict],
        "both_conflicts_exported": document["conflicts"] == [left_conflict, right_conflict],
        "both_conflicts_imported": imported.conflicts == [left_conflict, right_conflict],
        "retained_obligation_preserved": "left:commitment-1" in merged.retained_commitments,
        "retained_obligation_open": any(
            commitment.id == "left:commitment-1" and commitment.status == "open"
            for commitment in merged.commitments
        ),
        "collectives_terminated": {
            grant["id"]: grant["status"] for grant in document["collective_grants"]
        }
        == {"left:cg-left": "terminated", "right:cg-right": "terminated"},
        "snapshot_roundtrip": snapshot_restored.state_hash() == merged.state_hash(),
        "snapshot_conflicts": snapshot_restored.conflicts == merged.conflicts,
        "snapshot_retained": snapshot_restored.retained_commitments == merged.retained_commitments,
        "semantic_audit_ok": not errors,
        "compiler_requires_human_decision": plan["requires_human_decision"] == ["open conflict: drill"]
        or plan["requires_human_decision"]
        or plan["plan"][-1]["human_decision_required"] is True,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-merge-conflicts/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "errors": errors,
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
    print("IC-R0 merge conflicts OK: both sides' offline conflicts preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
