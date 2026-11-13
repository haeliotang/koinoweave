#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject host-specific absolute paths in research evidence."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence"
OUT = EVIDENCE / "path-hygiene.json"
FORBIDDEN = ("/Users/", "/private/", "/tmp/", "file://")


def strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from strings(child)


def main() -> int:
    violations: list[dict[str, str]] = []
    files = [path for path in sorted(EVIDENCE.glob("*.json")) if path.name != "path-hygiene.json"]
    for path in files:
        try:
            document = json.loads(path.read_text())
        except json.JSONDecodeError:
            violations.append({"file": path.name, "marker": "invalid-json"})
            continue
        for text in strings(document):
            for marker in FORBIDDEN:
                if marker in text:
                    violations.append({"file": path.name, "marker": marker})
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-path-hygiene/0",
                "status": "OK" if not violations else "FAILED",
                "forbidden_markers": list(FORBIDDEN),
                "violations": violations,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if violations:
        print(json.dumps(violations, indent=2))
        return 1
    print(f"IC-R0 path hygiene OK: {len(files)} evidence JSON files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
