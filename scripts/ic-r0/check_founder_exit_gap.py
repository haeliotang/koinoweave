#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Record the founder-exit authority gap: no successor can grant/dissolve/fission."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/founder-exit-gap.json"
SEED = 20261114


def expect_rejected(code: str, operation) -> str:
    try:
        operation()
    except ic_r0.Rejected as error:
        return error.code
    return "NOT_REJECTED"


def main() -> int:
    institution = ic_r0.base_workshop(SEED)
    institution.exit_member("alice", "alice")
    code_dissolve = expect_rejected("REJECTED_NO_AUTHORITY", lambda: institution.dissolve("bob"))
    code_fission = expect_rejected(
        "REJECTED_NO_AUTHORITY",
        lambda: institution.fission("bob", {"drill": "successor-a"}),
    )
    code_grant = expect_rejected(
        "REJECTED_NO_AUTHORITY",
        lambda: institution.grant("bob", "recovery-grant", "carla", "borrow", "saw"),
    )
    recovery = ic_r0.base_workshop(SEED)
    recovery.exit_member("alice", "alice")
    recovery.propose_collective(
        "bob", "cg-recovery", "bob", ["bob", "carla", "dan"], 2, "grant", None
    )
    recovery.approve_collective("bob", "cg-recovery")
    recovery.approve_collective("carla", "cg-recovery")
    recovery.grant("bob", "succession-borrow", "dan", "borrow", "saw")

    fission_recovery = ic_r0.base_workshop(SEED)
    fission_recovery.exit_member("alice", "alice")
    fission_recovery.propose_collective(
        "bob", "cg-fission", "bob", ["bob", "carla", "dan"], 2, "fission", None
    )
    fission_recovery.approve_collective("bob", "cg-fission")
    fission_recovery.approve_collective("carla", "cg-fission")
    fission_recovery.fission("bob", {"drill": "successor-a", "saw": "successor-b"})

    dissolution = ic_r0.base_workshop(SEED)
    dissolution.exit_member("alice", "alice")
    dissolution.propose_collective(
        "bob", "cg-dissolve", "bob", ["bob", "carla", "dan"], 2, "dissolve", None
    )
    dissolution.approve_collective("bob", "cg-dissolve")
    dissolution.approve_collective("carla", "cg-dissolve")
    dissolution.dissolve("bob")

    institution.borrow("bob", "drill")
    document = ic_r0.export_ir(institution)
    errors = check_ir_semantics.check(document)
    plan = ic_r0.compile_institution(document)
    checks = {
        "institution_still_active": institution.lifecycle == "active",
        "founder_exited": institution.members["alice"].status == "exited",
        "dissolve_blocked": code_dissolve == "REJECTED_NO_AUTHORITY",
        "fission_blocked": code_fission == "REJECTED_NO_AUTHORITY",
        "grant_blocked": code_grant == "REJECTED_NO_AUTHORITY",
        "normal_borrow_still_works": institution.resources["drill"].status == "borrowed",
        "collective_grant_recovery": recovery.collective_grants["cg-recovery"].status == "active"
        and recovery.authorities["succession-borrow"].active is True,
        "collective_dissolve_recovery": dissolution.lifecycle == "dissolved",
        "collective_fission_recovery": fission_recovery.lifecycle == "fissioned",
        "semantic_audit_ok": not errors,
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-founder-exit-gap/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "known_limitation": (
                    "After the founder exits, no member holds grant/dissolve/fission "
                    "authority, so direct succession is blocked and no successor is "
                    "invented. Recovery is possible only through an explicit collective "
                    "threshold action by active members; there is no unilateral or "
                    "automatic recovery path."
                ),
                "rejection_codes": {
                    "dissolve": code_dissolve,
                    "fission": code_fission,
                    "grant": code_grant,
                },
                "invariant": "IC0-S26",
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 founder-exit gap OK: direct succession blocked; collective recovery works")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
