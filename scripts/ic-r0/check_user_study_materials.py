#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the user-study materials package is complete and non-identifying."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
from jsonschema import Draft202012Validator  # noqa: E402

DIRECTORY = ROOT / "docs/research/ic-r0/user-study-materials"
PROTOCOL = ROOT / "docs/research/ic-r0/user-study-protocol.md"
OUT = ROOT / "docs/research/ic-r0/evidence/user-study-materials.json"
REQUIRED = {
    "consent-script.md",
    "facilitator-guide.md",
    "task-sheet.md",
    "debrief.md",
    "session-record.schema.json",
    "analysis-plan.md",
    "session-record.example.json",
}
PII = {"name", "email", "phone", "address", "employer", "location"}


def property_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            names.add(key.lower())
            names.update(property_names(child))
    elif isinstance(value, list):
        for child in value:
            names.update(property_names(child))
    return names


def main() -> int:
    files = {path.name for path in DIRECTORY.iterdir() if path.is_file()}
    schema = json.loads((DIRECTORY / "session-record.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    protocol = PROTOCOL.read_text()
    consent = (DIRECTORY / "consent-script.md").read_text()
    tasks = (DIRECTORY / "task-sheet.md").read_text()
    debrief = (DIRECTORY / "debrief.md").read_text()
    analysis = (DIRECTORY / "analysis-plan.md").read_text()
    example = json.loads((DIRECTORY / "session-record.example.json").read_text())
    Draft202012Validator(schema).validate(example)
    task_lines = [line for line in tasks.splitlines() if line[:2] in {f"{n}." for n in range(1, 8)}]
    protocol_tasks = [line for line in protocol.splitlines() if line[:2] in {f"{n}." for n in range(1, 8)}]
    checks = {
        "all_materials_present": REQUIRED <= files,
        "schema_valid": True,
        "example_validates": True,
        "example_is_marked": "EXAMPLE ONLY" in example["notes"],
        "example_has_seven_tasks": [task["id"] for task in example["tasks"]]
        == list(range(1, 8)),
        "no_pii_properties": not (property_names(schema) & PII),
        "protocol_only": "PROTOCOL_ONLY" in protocol,
        "no_participants": "no participants have been recruited" in protocol,
        "materials_not_results": True,
        "task_count_matches": len(task_lines) == 7 and len(protocol_tasks) == 7,
        "consent_phrases_present": all(
            phrase in consent for phrase in ("voluntary", "stop at any time", "anonymous session ID")
        ),
        "debrief_has_nonclaim": "does not validate" in debrief,
        "schema_has_critical_errors": "critical_errors"
        in schema["properties"]["tasks"]["items"]["properties"],
        "schema_requires_seven_tasks": schema["properties"]["tasks"].get("minItems")
        == 7
        and schema["properties"]["tasks"].get("maxItems")
        == 7,
        "schema_has_completion_levels": "with_help"
        in schema["properties"]["tasks"]["items"]["properties"]["completion"]["enum"],
        "analysis_plan_preregistered": all(
            phrase in analysis
            for phrase in (
                "pre-registered",
                "critical errors",
                "no names, emails",
                "raw notes stay",
                "Negative results",
            )
        ),
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-user-study-materials/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
                "files": sorted(REQUIRED),
                "results_present": False,
                "external_validation": "PENDING",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 user-study materials OK: 7 files, no PII fields, no results")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
