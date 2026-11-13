#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the migrated v1 fixture, export it and run semantic/compiler checks."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

V1 = ROOT / "docs/research/ic-r0/examples/workshop.ir.v1.json"
OUT = ROOT / "docs/research/ic-r0/evidence/migrated-roundtrip.json"


def main() -> int:
    document = json.loads(V1.read_text())
    errors = check_ir_semantics.check(document)
    institution = ic_r0.import_ir(document, 20261114)
    reexported = ic_r0.export_ir(institution)
    plan = ic_r0.compile_institution(document)
    checks = {
        "migrated_semantics_ok": not errors,
        "import_ok": bool(institution.members),
        "reexport_consistency": ic_r0.export_consistency(institution, reexported),
        "federation_none": reexported["federation"]["status"] == "none",
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
        "production_usable_false": plan["production_usable"] is False,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-migrated-roundtrip/0",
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
    print("IC-R0 migrated v1 roundtrip OK: import/export/compiler agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
