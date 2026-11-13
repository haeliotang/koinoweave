#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Export a simulator state to v1-draft IR and validate it against the schema."""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover
    print("jsonschema is required: python3 -m pip install jsonschema", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

SCHEMA = ROOT / "docs/research/ic-r0/institution-ir-1-draft.schema.json"
OUT = ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json"


def main() -> int:
    institution = ic_r0.base_workshop(20261114)
    institution.borrow("bob", "drill")
    institution.dispute("carla", "export schema check")
    institution.propose_collective(
        "alice", "collective-dan-saw", "dan", ["alice", "bob", "carla"], 2, "borrow", "saw"
    )
    institution.approve_collective("alice", "collective-dan-saw")
    institution.approve_collective("bob", "collective-dan-saw")
    institution.record_merge_decision(
        "alice", "claim:member:alice:frank", "keep_separate", "export consistency check"
    )
    document = ic_r0.export_ir(institution)
    errors = [error.message for error in Draft202012Validator(json.loads(SCHEMA.read_text())).iter_errors(document)]
    assert not errors, errors
    assert document["collective_grants"], "collective grants missing"
    assert document["merge_decisions"], "merge decisions missing"
    assert any(item["id"] == "drill" and item["custodian"] == "bob" for item in document["resources"])
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(
        "IC-R0 export schema OK: "
        f"{len(document['membership'])} members, {len(document['resources'])} resources, "
        f"{len(document['collective_grants'])} collective, {len(document['merge_decisions'])} decisions"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
