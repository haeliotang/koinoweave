#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Migrate the research IR from v0 to the additive v1-draft schema."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover
    print("jsonschema is required: python3 -m pip install jsonschema", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
IR = ROOT / "docs/research/ic-r0"
V0_SCHEMA = IR / "institution-ir.schema.json"
V1_SCHEMA = IR / "institution-ir-1-draft.schema.json"
V0_EXAMPLE = IR / "examples/workshop.ir.json"
OUT = IR / "examples/workshop.ir.v1.json"


def validate(document: dict, schema_path: Path) -> list[str]:
    validator = Draft202012Validator(json.loads(schema_path.read_text()))
    return [error.message for error in validator.iter_errors(document)]


def migrate(document: dict) -> dict:
    if document.get("ir_version") != "institution-ir/0":
        raise ValueError("only institution-ir/0 can be migrated")
    migrated = copy.deepcopy(document)
    migrated["ir_version"] = "institution-ir/1-draft"
    migrated.setdefault("collective_grants", [])
    migrated.setdefault("merge_decisions", [])
    migrated.setdefault("conflicts", [])
    migrated.setdefault("successors", [])
    migrated.setdefault("retained_commitments", [])
    federation = migrated.setdefault("federation", {})
    federation.setdefault("parent", None)
    federation.setdefault("status", "none" if federation.get("parent") is None else "active")
    federation.setdefault("delegated_authorities", [])
    federation.setdefault("exit_terms", None)
    for authority in migrated.get("authorities", []):
        authority.setdefault("remaining_uses", None)
        authority.setdefault("expires_at", None)
    return migrated


def main() -> int:
    source = json.loads(V0_EXAMPLE.read_text())
    errors = validate(source, V0_SCHEMA)
    assert not errors, errors
    migrated = migrate(source)
    errors = validate(migrated, V1_SCHEMA)
    assert not errors, errors

    # Critical facts must survive the additive migration.
    assert [m["id"] for m in migrated["membership"]] == [m["id"] for m in source["membership"]]
    assert [m["consent_record"] for m in migrated["membership"]] == [m["consent_record"] for m in source["membership"]]
    assert [r["id"] for r in migrated["resources"]] == [r["id"] for r in source["resources"]]
    assert migrated["commitments"] == source["commitments"]
    assert migrated["disputes"] == source["disputes"]
    assert [a["id"] for a in migrated["authorities"]] == [a["id"] for a in source["authorities"]]
    assert all(a["remaining_uses"] is None and a["expires_at"] is None for a in migrated["authorities"])
    assert migrated["collective_grants"] == []
    assert migrated["merge_decisions"] == []
    assert migrated["conflicts"] == []
    assert migrated["successors"] == []
    assert migrated["retained_commitments"] == []
    assert migrated["federation"] == {
        "parent": None,
        "status": "none",
        "delegated_authorities": [],
        "exit_terms": None,
    }

    # A forged version must not be accepted as already-migrated.
    forged = copy.deepcopy(source)
    forged["ir_version"] = "institution-ir/1-draft"
    assert validate(forged, V1_SCHEMA), "v0 body labeled v1 should fail schema"
    # Invalid negative expiry must fail.
    bad = copy.deepcopy(migrated)
    bad["authorities"][0]["expires_at"] = -1
    assert validate(bad, V1_SCHEMA), "negative expiry should fail schema"

    OUT.write_text(json.dumps(migrated, indent=2) + "\n")
    print(
        "IC-R0 IR migration OK: institution-ir/0 -> institution-ir/1-draft; "
        f"{len(migrated['membership'])} members, {len(migrated['authorities'])} authorities preserved"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
