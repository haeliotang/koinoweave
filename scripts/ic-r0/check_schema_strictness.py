#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject open-ended object schemas in the core research contracts."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = [
    ROOT / "docs/research/ic-r0/institution-ir.schema.json",
    ROOT / "docs/research/ic-r0/institution-ir-1-draft.schema.json",
    ROOT / "docs/research/ic-r0/compiler-plan.schema.json",
    ROOT / "docs/research/ic-r0/examples/external-contract-submission.schema.json",
]
OUT = ROOT / "docs/research/ic-r0/evidence/schema-strictness.json"


def open_objects(schema: object, path: str = "$") -> list[str]:
    found = []
    if isinstance(schema, dict):
        if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
            found.append(path)
        for key in ("properties", "patternProperties"):
            for name, child in schema.get(key, {}).items():
                found.extend(open_objects(child, f"{path}/{name}"))
        for key in ("items", "additionalProperties", "$defs", "definitions", "allOf", "anyOf", "oneOf"):
            if key in schema:
                found.extend(open_objects(schema[key], f"{path}/{key}"))
    elif isinstance(schema, list):
        for index, child in enumerate(schema):
            found.extend(open_objects(child, f"{path}/{index}"))
    return found


def main() -> int:
    findings = {}
    for path in SCHEMAS:
        schema = json.loads(path.read_text())
        open_paths = open_objects(schema)
        if open_paths:
            findings[path.name] = open_paths
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-schema-strictness/0",
                "status": "OK" if not findings else "FAILED",
                "schemas": [path.name for path in SCHEMAS],
                "open_objects": findings,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if findings:
        print(json.dumps(findings, indent=2))
        return 1
    print(f"IC-R0 schema strictness OK: {len(SCHEMAS)} contracts closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
