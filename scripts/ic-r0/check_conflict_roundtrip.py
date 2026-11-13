#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify offline conflict records survive v1 export/import unchanged."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/conflict-roundtrip.json"


def main() -> int:
    seed = 20261114
    institution = ic_r0.base_workshop(seed)
    left = copy.deepcopy(institution)
    right = copy.deepcopy(institution)
    left.borrow("bob", "drill")
    right.borrow("carla", "drill")
    conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    left.conflicts.append(conflict)
    left.emit("partition_merged", "system", conflict=conflict)
    document = ic_r0.export_ir(left)
    errors = check_ir_semantics.check(document)
    restored = ic_r0.import_ir(document, seed)
    checks = {
        "export_contains_conflict": document.get("conflicts") == [conflict],
        "semantic_audit_ok": not errors,
        "import_preserves_conflict": restored.conflicts == [conflict],
        "resource_remains_borrowed": restored.resources["drill"].status == "borrowed",
        "no_silent_resolution": restored.conflicts[0]["resolution"] == "OPEN_CONFLICT",
    }
    document_out = {
        "format": "ic-r0-conflict-roundtrip/0",
        "status": "OK" if all(checks.values()) else "FAILED",
        "checks": checks,
        "errors": errors,
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document_out, indent=2, sort_keys=True) + "\n")
    if not all(checks.values()):
        print(json.dumps(document_out, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 conflict roundtrip OK: open conflict preserved through v1 IR")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
