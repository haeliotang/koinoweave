#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check numeric claims in research docs against current evidence."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import verify_all  # noqa: E402

DOCS = ROOT / "docs/research/ic-r0"
OUT = DOCS / "evidence/doc-claims.json"


def load(name: str) -> dict:
    return json.loads((DOCS / "evidence" / name).read_text())


def main() -> int:
    evidence = load("ic-r0-evidence.json")
    illegal = load("illegal-ir-cases.json")
    event = load("event-schema.json")
    docs_links = load("docs-links.json")
    bundle = load("review-bundle-check.json")
    fuzz = load("fuzz-federation.json")
    expected = {
        "scenario_count": len(evidence["scenarios"]),
        "illegal_cases": illegal["case_count"],
        "events": event["events"],
        "docs_links": docs_links["links_checked"],
        "bundle_entries": bundle["entries"],
        "federation_fuzz_seeds": len(fuzz["seeds"]),
        "verification_checks": len(verify_all.CHECKS),
    }
    mismatches = []
    for path in sorted(DOCS.glob("*.md")):
        text = path.read_text()
        claims = {
            "scenario_count": [int(v) for v in re.findall(r"scenario_count = (\d+)", text)],
            "illegal_cases": [int(v) for v in re.findall(r"(\d+) cases rejected", text)],
            "events": [int(v) for v in re.findall(r"(\d+) events across", text)],
            "docs_links": [int(v) for v in re.findall(r"(\d+) local links resolve", text)],
            "bundle_entries": [int(v) for v in re.findall(r"(\d+) entries, bytes match", text)],
            "federation_fuzz_seeds": [int(v) for v in re.findall(r"federation fuzz OK: (\d+) seeds", text)],
            "verification_checks": [int(v) for v in re.findall(r"verification: (\d+)/\d+ checks passed", text)],
        }
        for key, values in claims.items():
            for value in values:
                if value != expected[key]:
                    mismatches.append(
                        {"file": path.name, "claim": key, "found": value, "expected": expected[key]}
                    )
    result = {
        "format": "ic-r0-doc-claims/0",
        "status": "OK" if not mismatches else "FAILED",
        "expected": expected,
        "mismatches": mismatches,
    }
    OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if mismatches:
        for item in mismatches:
            print(f"{item['file']}: {item['claim']}={item['found']} expected {item['expected']}", file=sys.stderr)
        return 1
    print("IC-R0 doc claims OK: numeric claims match evidence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
