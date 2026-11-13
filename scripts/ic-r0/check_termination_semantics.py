#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that dissolution retains open obligations but deactivates authorities."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/termination-semantics.json"


def main() -> int:
    institution = ic_r0.base_workshop(20261114)
    institution.borrow("bob", "drill")
    institution.dispute("carla", "drill")
    offline_conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    institution.conflicts.append(offline_conflict)
    institution.emit("partition_merged", "system", conflict=dict(offline_conflict))
    institution.propose_collective("alice", "cg-dissolve", "bob", ["alice", "bob", "carla"], 2, "borrow", "saw")
    institution.approve_collective("alice", "cg-dissolve")
    institution.approve_collective("bob", "cg-dissolve")
    institution.exit_member("bob", "bob")
    ladder_before = (institution.resources["ladder"].ownership, institution.resources["ladder"].owner_member)
    institution.dissolve("alice")
    document = ic_r0.export_ir(institution)
    errors = check_ir_semantics.check(document)
    plan = ic_r0.compile_institution(document)
    checks = {
        "lifecycle_dissolved": document["institution"]["lifecycle"] == "dissolved",
        "open_obligation_retained": any(item["status"] == "open" for item in document["commitments"]),
        "retained_commitment_exported": document["retained_commitments"] == ["commitment-1"],
        "open_dispute_retained": any(item["status"] == "open" for item in document["disputes"]),
        "offline_conflict_retained": document["conflicts"] == [offline_conflict],
        "collective_terminated": document["collective_grants"][0]["status"] == "terminated",
        "private_property_unchanged": (
            document["resources"][2]["ownership"],
            document["resources"][2].get("owner_member"),
        ) == ladder_before,
        "no_active_authorities": all(not item["active"] for item in document["authorities"]),
        "semantic_audit_ok": not errors,
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
        "production_usable_false": plan["production_usable"] is False,
    }
    federated = ic_r0.base_workshop(20261114)
    federated.join_federation(
        "alice",
        "parent-before-failure",
        [{"id": "fed-before-failure", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    federated.federation_failure()
    federated.borrow("bob", "drill")
    federated.dissolve("alice")
    federated_document = ic_r0.export_ir(federated)
    federated_errors = check_ir_semantics.check(federated_document)
    federated_plan = ic_r0.compile_institution(federated_document)
    checks["federated_dissolution_ok"] = (
        federated_document["institution"]["lifecycle"] == "dissolved"
        and federated_document["federation"]["status"] == "failed"
        and any(item["status"] == "open" for item in federated_document["commitments"])
        and all(not item["active"] for item in federated_document["authorities"])
        and not federated_errors
        and federated_plan["status"] == "SIMULATION_PLAN_ONLY"
    )
    errors = errors + federated_errors
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-termination-semantics/0",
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
    print("IC-R0 termination semantics OK: obligations retained, authorities inactive")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
