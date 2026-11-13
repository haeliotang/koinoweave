#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mutate each v1 export field and require export_consistency to fail."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/export-consistency-mutations.json"


def mutations(document: dict) -> dict:
    return {
        "lifecycle": lambda d: d["institution"].__setitem__("lifecycle", "dissolved"),
        "membership": lambda d: d["membership"][0].__setitem__("status", "exited"),
        "resources": lambda d: d["resources"][0].__setitem__("status", "maintenance"),
        "authorities": lambda d: d["authorities"][0].__setitem__("active", False),
        "commitments": lambda d: d["commitments"][0].__setitem__("status", "fulfilled"),
        "disputes": lambda d: d["disputes"].append({"id": "forged-dispute"}),
        "conflicts": lambda d: d["conflicts"].append({"resource": "forged"}),
        "successors": lambda d: d["successors"].append({"id": "forged", "resources": [], "authorities": []}),
        "retained_commitments": lambda d: d["retained_commitments"].append("forged-commitment"),
        "federation": lambda d: d["federation"].__setitem__("status", "failed"),
        "collective_grants": lambda d: d["collective_grants"][0].__setitem__("status", "terminated"),
        "merge_decisions": lambda d: d["merge_decisions"].append({"id": "forged-merge"}),
    }


def main() -> int:
    institution = ic_r0.base_workshop(20261114)
    institution.borrow("bob", "drill")
    institution.dispute("carla", "drill")
    institution.propose_collective("alice", "grant-1", "bob", ["alice", "carla"], 2, "borrow", "saw")
    document = ic_r0.export_ir(institution)
    checks = {"baseline_consistent": ic_r0.export_consistency(institution, document)}
    failures = {}
    for name, mutate in mutations(document).items():
        candidate = copy.deepcopy(document)
        mutate(candidate)
        detected = not ic_r0.export_consistency(institution, candidate)
        failures[name] = detected
        checks[f"detects_{name}"] = detected
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-export-consistency-mutations/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "mutations": len(failures),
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
    print(f"IC-R0 export mutation audit OK: {len(failures)} mutations detected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
