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
        institution.join_federation(
            "alice",
            f"parent-{seed}",
            [{"id": f"fed-{seed}", "holder": "bob", "action": "borrow", "resource": "drill"}],
        )
        institution.federation_failure()
        assert institution.federation["status"] == "failed"
        assert institution.authorities[f"fed-{seed}"].active is False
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
        assert restored.federation["delegated_authorities"] == [f"fed-{seed}"]
        assert restored.authorities[f"fed-{seed}"].active is False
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
