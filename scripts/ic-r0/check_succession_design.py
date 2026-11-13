#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keep the succession design a research hypothesis, not an implementation claim."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/research/ic-r0/succession-design.md"
OUT = ROOT / "docs/research/ic-r0/evidence/succession-design.json"


def main() -> int:
    text = DOC.read_text()
    checks = {
        "hypothesis_marked": "RESEARCH_HYPOTHESIS" in text,
        "not_implemented": "not implemented as a new runtime feature" in text,
        "three_candidates": all(
            phrase in text
            for phrase in [
                "Pre-exit explicit succession grant",
                "Post-exit collective recovery",
                "Hybrid",
            ]
        ),
        "requirements_present": "Requirements for any future mechanism" in text,
        "external_validation_required": "external\nvalidation with real participants" in text,
        "no_implemented_claim": "IMPLEMENTED" not in text and "VALIDATED_IN_REAL_WORLD" not in text,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-succession-design/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2))
        return 1
    print("IC-R0 succession design OK: hypothesis and boundaries preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
