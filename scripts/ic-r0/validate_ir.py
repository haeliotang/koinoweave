#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate the IC-R0 Institution IR example against its research JSON Schema."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - environment dependent
    print("jsonschema is required: python3 -m pip install jsonschema", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "docs/research/ic-r0/institution-ir.schema.json"
V1_SCHEMA = ROOT / "docs/research/ic-r0/institution-ir-1-draft.schema.json"
EXAMPLE = ROOT / "docs/research/ic-r0/examples/workshop.ir.json"
V1_EXAMPLE = ROOT / "docs/research/ic-r0/examples/workshop.ir.v1.json"
V1_CONFLICT = ROOT / "docs/research/ic-r0/examples/conflict.ir.json"


def validate(document: dict, schema_path: Path = SCHEMA) -> list[str]:
    validator = Draft202012Validator(json.loads(schema_path.read_text()))
    return [error.message for error in validator.iter_errors(document)]


def main() -> int:
    example = json.loads(EXAMPLE.read_text())
    errors = validate(example)
    assert not errors, errors

    no_consent = copy.deepcopy(example)
    no_consent["membership"][0]["consent_record"] = ""
    assert validate(no_consent), "missing consent should fail"

    unknown = copy.deepcopy(example)
    unknown["ir_version"] = "institution-ir/999"
    assert validate(unknown), "unknown IR version should fail"

    unknown_section = copy.deepcopy(example)
    unknown_section["shadow_authority"] = {"bypass": True}
    assert validate(unknown_section), "unknown top-level section should fail"

    private_no_owner = copy.deepcopy(example)
    private_no_owner["resources"][2].pop("owner_member")
    assert validate(private_no_owner), "private resource without owner should fail"

    for path in (V1_EXAMPLE, V1_CONFLICT):
        v1 = json.loads(path.read_text())
        assert not validate(v1, V1_SCHEMA), f"{path.name}: invalid v1 example"

    v1_unknown_federation = json.loads(V1_EXAMPLE.read_text())
    v1_unknown_federation["federation"]["shadow_authority"] = True
    assert validate(v1_unknown_federation, V1_SCHEMA), "unknown federation field should fail"

    print("IC-R0 IR schema validation OK: v0/v1 examples valid; invalid fixtures rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
