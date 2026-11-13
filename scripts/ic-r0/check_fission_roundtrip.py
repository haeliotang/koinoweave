#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify fission successors and retained obligations through v1 IR."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fission-roundtrip.json"


def main() -> int:
    seed = 20261114
    institution = ic_r0.base_workshop(seed)
    institution.borrow("bob", "drill")
    institution.dispute("carla", "drill")
    offline_conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    institution.conflicts.append(offline_conflict)
    institution.emit("partition_merged", "system", conflict=dict(offline_conflict))
    institution.propose_collective("alice", "cg-fission", "bob", ["alice", "bob", "carla"], 2, "borrow", "saw")
    institution.approve_collective("alice", "cg-fission")
    institution.approve_collective("bob", "cg-fission")
    institution.exit_member("bob", "bob")
    institution.fission("alice", {"drill": "successor-a", "saw": "successor-b"})
    document = ic_r0.export_ir(institution)
    errors = check_ir_semantics.check(document)
    restored = ic_r0.import_ir(document, seed)
    plan = ic_r0.compile_institution(document)
    checks = {
        "lifecycle_fissioned": document["institution"]["lifecycle"] == "fissioned",
        "successors_exported": len(document["successors"]) == 2,
        "successors_have_no_authorities": all(not item["authorities"] for item in document["successors"]),
        "semantic_audit_ok": not errors,
        "successors_imported": restored.successors == institution.successors,
        "obligation_retained": any(item.status == "open" for item in restored.commitments),
        "retained_commitment_exported": document["retained_commitments"] == ["commitment-1"],
        "retained_commitment_imported": restored.retained_commitments == ["commitment-1"],
        "dispute_retained": any(item.status == "open" for item in restored.disputes),
        "offline_conflict_retained": document["conflicts"] == [offline_conflict],
        "successor_ids_distinct": len({item["id"] for item in document["successors"]}) == 2,
        "collective_terminated": document["collective_grants"][0]["status"] == "terminated",
        "collective_not_inherited": all(not item["authorities"] for item in document["successors"]),
        "restored_collective_terminated": restored.collective_grants["cg-fission"].status == "terminated",
        "authorities_inactive": all(not item.active for item in restored.authorities.values()),
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
        "production_usable_false": plan["production_usable"] is False,
    }
    federated = ic_r0.base_workshop(seed)
    federated.join_federation(
        "alice",
        "parent-before-failure",
        [{"id": "fed-before-failure", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    federated.federation_failure()
    federated.borrow("bob", "drill")
    federated.fission("alice", {"drill": "successor-a", "saw": "successor-b"})
    federated_document = ic_r0.export_ir(federated)
    federated_errors = check_ir_semantics.check(federated_document)
    checks["federated_fission_ok"] = (
        federated_document["institution"]["lifecycle"] == "fissioned"
        and federated_document["federation"]["status"] == "failed"
        and len(federated_document["successors"]) == 2
        and all(not item["authorities"] for item in federated_document["successors"])
        and any(item["status"] == "open" for item in federated_document["commitments"])
        and not federated_errors
    )
    errors = errors + federated_errors
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-fission-roundtrip/0",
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
    print("IC-R0 fission roundtrip OK: successors and obligations preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
