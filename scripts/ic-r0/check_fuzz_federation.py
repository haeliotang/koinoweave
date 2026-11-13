#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fuzz federation join/failure and IR roundtrip."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fuzz-federation.json"


def main() -> int:
    seeds = list(range(1, 11))
    runs = []
    for seed in seeds:
        institution = ic_r0.base_workshop(seed)
        institution.borrow("bob", "drill")
        institution.exit_member("bob", "bob")
        institution.propose_collective("alice", "cg-fed", "dan", ["alice", "carla", "dan"], 2, "borrow", "saw")
        institution.approve_collective("alice", "cg-fed")
        institution.approve_collective("carla", "cg-fed")
        delegated = [
            {"id": f"fed-borrow-{seed}", "holder": "dan", "action": "borrow", "resource": "drill"},
            {"id": f"fed-return-{seed}", "holder": "dan", "action": "return", "resource": "drill"},
            {"id": f"fed-borrow-carla-{seed}", "holder": "carla", "action": "borrow", "resource": "saw"},
            {"id": f"fed-grant-eve-{seed}", "holder": "eve", "action": "grant", "resource": None},
        ]
        offline_conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
        institution.conflicts.append(offline_conflict)
        institution.emit("partition_merged", "system", conflict=dict(offline_conflict))
        institution.join_federation("alice", f"parent-{seed}", delegated)
        if seed % 3 == 0:
            institution.dispute("carla", "drill")
        institution.federation_failure()
        assert institution.federation["status"] == "failed"
        assert all(institution.authorities[item["id"]].active is False for item in delegated)
        assert institution.authorities["auth-borrow-dan"].active is True
        assert institution.authority_for("eve", "grant") is None
        assert institution.conflicts == [offline_conflict]
        assert institution.collective_grants["cg-fed"].status == "active"
        assert institution.authorities["cg-fed"].active is True
        assert institution.retained_commitments == ["commitment-1"]
        assert not [
            authority for authority in institution.authorities.values()
            if authority.source.startswith("federation:") and authority.active
        ]
        document = ic_r0.export_ir(institution)
        errors = check_ir_semantics.check(document)
        if errors:
            raise AssertionError(f"seed={seed} federation semantic errors: {errors}")
        restored = ic_r0.import_ir(document, seed)
        assert restored.federation["status"] == "failed"
        assert restored.federation["delegated_authorities"] == [item["id"] for item in delegated]
        assert all(restored.authorities[item["id"]].active is False for item in delegated)
        assert restored.conflicts == [offline_conflict]
        assert restored.collective_grants["cg-fed"].status == "active"
        assert restored.authorities["cg-fed"].active is True
        assert restored.retained_commitments == ["commitment-1"]
        assert restored.state_hash() == institution.state_hash()
        plan = ic_r0.compile_institution(document)
        assert plan["status"] in {"SIMULATION_PLAN_ONLY", "REQUIRES_HUMAN_DECISION"}
        assert plan["production_usable"] is False
        runs.append({"seed": seed, "state_hash": institution.state_hash(), "status": "OK"})
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-fuzz-federation/0",
                "status": "OK",
                "seeds": seeds,
                "runs": runs,
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 federation fuzz OK: {len(seeds)} seeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
