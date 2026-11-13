#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keep repeated numeric claims in docs aligned with generated evidence."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/research/ic-r0"
EVIDENCE = DOCS / "evidence"
OUT = EVIDENCE / "doc-counts.json"


def main() -> int:
    evidence = json.loads((EVIDENCE / "ic-r0-evidence.json").read_text())
    scenarios = len(evidence["scenarios"])
    events = sum(len(scenario["events"]) for scenario in evidence["scenarios"])
    invariants = len(set(re.findall(r"IC0-S\d+", (DOCS / "invariants.md").read_text())))
    checks = len(re.findall(r'^\s*\("', (ROOT / "scripts/ic-r0/verify_all.py").read_text(), re.M))
    expected = {
        "scenarios": scenarios,
        "events": events,
        "invariants": invariants,
        "checks": checks,
    }
    errors: list[str] = []
    patterns = {
        "scenarios": re.compile(r"(?:all|across|x|deterministic|re-runs all) (\d+) scenarios"),
        "events": re.compile(r"(\d+) events across"),
        "checks": re.compile(r"\b(\d+)/(\d+) checks passed\b|\bfor (\d+) checks\b"),
        "invariants": re.compile(r"S1[–-]S(\d+)"),
    }
    for path in sorted(DOCS.glob("*.md")):
        text = path.read_text()
        for value in patterns["scenarios"].findall(text):
            if int(value) != expected["scenarios"]:
                errors.append(f"{path.name}: {value} scenarios != {expected['scenarios']}")
        for value in patterns["events"].findall(text):
            if int(value) != expected["events"]:
                errors.append(f"{path.name}: {value} events != {expected['events']}")
        for groups in patterns["checks"].findall(text):
            for value in groups:
                if value and int(value) != expected["checks"]:
                    errors.append(f"{path.name}: {value} checks != {expected['checks']}")
        for value in patterns["invariants"].findall(text):
            if int(value) != expected["invariants"]:
                errors.append(f"{path.name}: S1-S{value} != S1-S{expected['invariants']}")
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-doc-counts/0",
                "status": "OK" if not errors else "FAILED",
                "expected": expected,
                "errors": errors,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if errors:
        print("\n".join(errors))
        return 1
    print(f"IC-R0 doc counts OK: {scenarios} scenarios, {events} events, {checks} checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
