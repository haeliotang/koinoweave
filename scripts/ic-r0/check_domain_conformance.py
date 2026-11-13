#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the shared domain vectors against Python and JavaScript implementations."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/domain-pack-conformance.json"
NODE = ROOT / "scripts/ic-r0/test_domain_vectors.js"


def main() -> int:
    python_results = ic_r0.run_domain_vectors(20261114)
    node = subprocess.run(
        ["node", str(NODE), "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    javascript_results = json.loads(node.stdout)["results"]
    matches = python_results == javascript_results
    vectors = json.loads((ROOT / "docs/research/ic-r0/domain-pack-vectors.json").read_text())
    document = {
        "format": "ic-r0-domain-conformance/0",
        "scope": "SIMULATION_ONLY",
        "vector_count": len(vectors["vectors"]),
        "match": matches,
        "python": python_results,
        "javascript": javascript_results,
        "not_external_validation": True,
        "note": "JavaScript is a second local implementation; this is not an external implementer validation.",
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"domain conformance: {len(python_results)} vectors, match={matches}")
    if not matches:
        for left, right in zip(python_results, javascript_results):
            if left != right:
                print("MISMATCH", left["id"], left["actual"], right["actual"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
