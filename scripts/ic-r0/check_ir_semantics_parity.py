#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require Python and JavaScript semantic audits to reject the same illegal fixtures."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_illegal_states  # noqa: E402
import check_ir_semantics  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/ir-semantics-parity.json"
NODE = ROOT / "scripts/ic-r0/check_ir_semantics.js"
VALID = ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json"


def main() -> int:
    base = json.loads(VALID.read_text())
    cases = check_illegal_states.build_cases(base)
    results = []
    matches = True
    with tempfile.TemporaryDirectory() as temporary:
        for name, document in cases.items():
            path = Path(temporary) / f"{name}.json"
            path.write_text(json.dumps(document))
            python_errors = check_ir_semantics.check(document)
            node = subprocess.run(
                ["node", str(NODE), str(path), "--json"], check=False, capture_output=True, text=True
            )
            javascript = json.loads(node.stdout)
            python_rejects = bool(python_errors)
            javascript_rejects = bool(javascript.get("errors"))
            case_matches = python_rejects and javascript_rejects
            matches = matches and case_matches
            results.append(
                {
                    "case": name,
                    "python_rejects": python_rejects,
                    "javascript_rejects": javascript_rejects,
                    "match": case_matches,
                }
            )
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-ir-semantics-parity/0",
                "status": "OK" if matches else "FAILED",
                "cases": results,
                "case_count": len(results),
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    failed = [item["case"] for item in results if not item["match"]]
    if failed:
        print(f"parity failures: {failed}", file=sys.stderr)
        return 1
    print(f"IC-R0 IR semantics parity OK: {len(results)} illegal cases rejected by both")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
