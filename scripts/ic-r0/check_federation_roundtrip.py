#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify federation status and delegated authorities survive v1 IR roundtrip."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/federation-roundtrip.json"


def main() -> int:
    seed = 20261114
    institution = ic_r0.base_workshop(seed)
    institution.join_federation(
        "alice",
        "parent-coop",
        [{"id": "fed-borrow-bob", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    institution.federation_failure()
    document = ic_r0.export_ir(institution)
    errors = check_ir_semantics.check(document)
    restored = ic_r0.import_ir(document, seed)
    plan = ic_r0.compile_institution(document)
    checks = {
        "export_status_failed": document["federation"]["status"] == "failed",
        "export_delegated_preserved": document["federation"]["delegated_authorities"] == ["fed-borrow-bob"],
        "semantic_audit_ok": not errors,
        "import_status_failed": restored.federation["status"] == "failed",
        "import_delegated_preserved": restored.federation["delegated_authorities"] == ["fed-borrow-bob"],
        "delegated_authority_inactive": restored.authorities["fed-borrow-bob"].active is False,
        "compiler_plan_only": plan["status"] == "SIMULATION_PLAN_ONLY",
        "production_usable_false": plan["production_usable"] is False,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-federation-roundtrip/0",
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
    print("IC-R0 federation roundtrip OK: failed status and delegated set preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
