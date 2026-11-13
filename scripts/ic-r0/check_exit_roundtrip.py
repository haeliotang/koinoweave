#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify retained exit obligations through v1 IR."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/exit-roundtrip.json"


def main() -> int:
    seed = 20261114
    institution = ic_r0.base_workshop(seed)
    institution.borrow("bob", "drill")
    institution.dispute("bob", "drill")
    offline_conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    institution.conflicts.append(offline_conflict)
    institution.emit("partition_merged", "system", conflict=dict(offline_conflict))
    institution.exit_member("bob", "bob")
    document = ic_r0.export_ir(institution)
    errors = check_ir_semantics.check(document)
    restored = ic_r0.import_ir(document, seed)
    plan = ic_r0.compile_institution(document)
    checks = {
        "retained_exported": len(document["retained_commitments"]) == 1,
        "semantic_audit_ok": not errors,
        "retained_imported": restored.retained_commitments == institution.retained_commitments,
        "obligation_still_open": any(item.status == "open" for item in restored.commitments),
        "member_exited": restored.members["bob"].status == "exited",
        "open_dispute_retained": any(item.status == "open" for item in restored.disputes),
        "offline_conflict_retained": document["conflicts"] == [offline_conflict],
        "member_authority_inactive": restored.authorities["auth-borrow-bob"].active is False,
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
        "production_usable_false": plan["production_usable"] is False,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-exit-roundtrip/0",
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
    print("IC-R0 exit roundtrip OK: retained obligation preserved after exit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
