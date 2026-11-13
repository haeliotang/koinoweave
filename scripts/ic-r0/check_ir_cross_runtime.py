#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare Python and JavaScript semantic audits of the exported v1 IR."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

STATIC_DOCUMENTS = [
    ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json",
    ROOT / "docs/research/ic-r0/examples/conflict.ir.json",
]
NODE = ROOT / "scripts/ic-r0/check_ir_semantics.js"
OUT = ROOT / "docs/research/ic-r0/evidence/ir-cross-runtime.json"


def label(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return f"generated/{path.name}"


def generated_documents(directory: Path) -> list[Path]:
    federation = ic_r0.base_workshop(20261114)
    federation.join_federation(
        "alice",
        "parent-coop",
        [{"id": "fed-borrow-bob", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    federation.federation_failure()
    fission = ic_r0.base_workshop(20261114)
    fission.borrow("bob", "drill")
    fission.fission("alice", {"drill": "successor-a", "saw": "successor-b"})
    exited = ic_r0.base_workshop(20261114)
    exited.borrow("bob", "drill")
    exited.exit_member("bob", "bob")
    paths = []
    for name, institution in (
        ("federation.ir.json", federation),
        ("fission.ir.json", fission),
        ("exit.ir.json", exited),
    ):
        path = directory / name
        path.write_text(json.dumps(ic_r0.export_ir(institution)))
        paths.append(path)
    return paths


def main() -> int:
    results = []
    matches = True
    with tempfile.TemporaryDirectory() as temporary:
        documents = STATIC_DOCUMENTS + generated_documents(Path(temporary))
        for path in documents:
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
                    "document": label(path),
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
