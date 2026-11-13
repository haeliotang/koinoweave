#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require observed rejection/blocking codes to match the documented registry."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
DOC = ROOT / "docs/research/ic-r0/rejection-codes.md"
OUT = ROOT / "docs/research/ic-r0/evidence/rejection-codes.json"
GUARD = ROOT / "docs/research/ic-r0/evidence/merge-federation-guard.json"


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    observed = {
        rejection["code"] for scenario in evidence["scenarios"] for rejection in scenario["rejections"]
    }
    guard = json.loads(GUARD.read_text())
    if guard.get("rejection_code"):
        observed.add(guard["rejection_code"])
    observed = sorted(observed)
    documented = sorted(set(re.findall(r"`((?:REJECTED|BLOCKED|REQUIRES)_[A-Z_]+)`", DOC.read_text())))
    checks = {
        "all_observed_documented": set(observed) <= set(documented),
        "all_documented_observed": set(documented) <= set(observed),
        "observed_count": len(observed),
        "documented_count": len(documented),
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-rejection-codes/0",
                "status": "OK" if observed == documented else "FAILED",
                "observed": observed,
                "documented": documented,
                "checks": checks,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if observed != documented:
        print(json.dumps({"observed": observed, "documented": documented}, indent=2))
        return 1
    print(f"IC-R0 rejection codes OK: {len(observed)} codes documented")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
