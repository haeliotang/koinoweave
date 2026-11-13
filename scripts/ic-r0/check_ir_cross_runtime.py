#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare Python and JavaScript semantic audits of the exported v1 IR."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402

DOCUMENTS = [
    ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json",
    ROOT / "docs/research/ic-r0/examples/conflict.ir.json",
]
NODE = ROOT / "scripts/ic-r0/check_ir_semantics.js"
OUT = ROOT / "docs/research/ic-r0/evidence/ir-cross-runtime.json"


def main() -> int:
    results = []
    matches = True
    for path in DOCUMENTS:
        document = json.loads(path.read_text())
        python_errors = check_ir_semantics.check(document)
        node = subprocess.run(
            ["node", str(NODE), str(path), "--json"], check=False, capture_output=True, text=True
        )
        javascript = json.loads(node.stdout)
        document_matches = python_errors == javascript.get("errors", []) and node.returncode == 0
        matches = matches and document_matches
        results.append(
            {
                "document": str(path.relative_to(ROOT)),
                "python_errors": python_errors,
                "javascript": javascript,
                "match": document_matches,
            }
        )
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-ir-cross-runtime/0",
                "documents": results,
                "match": matches,
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 IR cross-runtime: {len(results)} documents, match={matches}")
    return 0 if matches else 1

if __name__ == "__main__":
    raise SystemExit(main())
