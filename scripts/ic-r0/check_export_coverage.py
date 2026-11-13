#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that every simulator state field has a v1 export mapping."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/export-coverage.json"
MAPPING = {
    "lifecycle": "institution.lifecycle",
    "members": "membership",
    "resources": "resources",
    "authorities": "authorities",
    "commitments": "commitments",
    "disputes": "disputes",
    "conflicts": "conflicts",
    "successors": "successors",
    "retained_commitments": "retained_commitments",
    "federation": "federation",
    "collective_grants": "collective_grants",
    "merge_decisions": "merge_decisions",
}


def main() -> int:
    institution = ic_r0.base_workshop(20261114)
    state_keys = set(institution.state().keys())
    document = ic_r0.export_ir(institution)
    export_keys = set(document.keys())
    missing_state = sorted(state_keys - set(MAPPING))
    stale_mappings = sorted(set(MAPPING) - state_keys)
    unmapped = []
    for state_key, target in MAPPING.items():
        if target.startswith("institution."):
            present = target.split(".", 1)[1] in document.get("institution", {})
        else:
            present = target in export_keys
        if not present:
            unmapped.append({"state": state_key, "export": target})
    consistent = ic_r0.export_consistency(institution, document)
    checks = {
        "all_state_fields_mapped": not missing_state,
        "no_stale_mappings": not stale_mappings,
        "all_targets_present": not unmapped,
        "export_consistency": consistent,
        "state_field_count": len(state_keys),
        "mapping_count": len(MAPPING),
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-export-coverage/0",
                "status": "OK" if all(
                    [not missing_state, not stale_mappings, not unmapped, consistent]
                ) else "FAILED",
                "checks": checks,
                "mapping": MAPPING,
                "missing_state_fields": missing_state,
                "stale_mappings": stale_mappings,
                "unmapped_targets": unmapped,
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if missing_state or stale_mappings or unmapped or not consistent:
        print(json.dumps({"missing": missing_state, "stale": stale_mappings, "unmapped": unmapped, "consistent": consistent}, indent=2), file=sys.stderr)
        return 1
    print(f"IC-R0 export coverage OK: {len(state_keys)} state fields mapped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
