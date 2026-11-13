#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject evidence statuses that imply real-world validation or deployment."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence"
OUT = EVIDENCE / "status-vocabulary.json"
ALLOWED = {
    "OK",
    "FAILED",
    "SIMULATED",
    "PARTIAL_SIMULATION",
    "EXTERNAL_VALIDATION_PENDING",
}
FORBIDDEN = ("VALIDATED", "PRODUCTION", "DEPLOYED", "GUARANTEED", "LEGALLY_BINDING")


def main() -> int:
    errors: list[str] = []
    checked = 0
    for path in sorted(EVIDENCE.glob("*.json")):
        if path.name == OUT.name:
            continue
        document = json.loads(path.read_text())
        checked += 1
        status = document.get("status")
        if status is not None:
            if status not in ALLOWED:
                errors.append(f"{path.name}: unknown status {status}")
            if any(word in str(status) for word in FORBIDDEN):
                errors.append(f"{path.name}: forbidden status {status}")
        external = document.get("external_validation")
        if external not in (None, "PENDING", False):
            errors.append(f"{path.name}: external_validation={external!r}")
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-status-vocabulary/0",
                "status": "OK" if not errors else "FAILED",
                "files_checked": checked,
                "allowed_statuses": sorted(ALLOWED),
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
    print(f"IC-R0 status vocabulary OK: {checked} evidence files, no validation claims")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
