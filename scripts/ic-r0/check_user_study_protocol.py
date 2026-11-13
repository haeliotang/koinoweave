#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that the user-study protocol is present and retains its boundaries."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = ROOT / "docs/research/ic-r0/user-study-protocol.md"
OUT = ROOT / "docs/research/ic-r0/evidence/user-study-protocol.json"
SECTIONS = [
    "Purpose",
    "Non-claims",
    "Participants",
    "Consent",
    "Tasks",
    "Measures",
    "Data handling",
    "Stop criteria",
    "What would count as evidence",
    "Results",
]


def main() -> int:
    text = PROTOCOL.read_text()
    missing = [section for section in SECTIONS if f"## {section}" not in text]
    checks = {
        "status_protocol_only": "PROTOCOL_ONLY" in text,
        "external_validation_pending": "EXTERNAL_VALIDATION_PENDING" in text,
        "no_results_claimed": "None. This document is a protocol, not a study result." in text,
        "sections_present": not missing,
        "consent_and_withdrawal": "right to stop" in text,
        "keyboard_task": "keyboard only" in text,
        "screen_reader_consideration": "screen-reader" in text,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-user-study-protocol/0",
                "status": "OK" if not missing and all(checks.values()) else "FAILED",
                "checks": checks,
                "missing_sections": missing,
                "not_a_study_result": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 user-study protocol OK: sections and boundaries present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
