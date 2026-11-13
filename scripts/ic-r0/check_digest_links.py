#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that derived artifacts reference the current canonical evidence."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
ACCEPTANCE = ROOT / "docs/research/ic-r0/evidence/acceptance.json"
OUT = ROOT / "docs/research/ic-r0/evidence/digest-links.json"


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    acceptance = json.loads(ACCEPTANCE.read_text())
    canonical = "sha256:" + hashlib.sha256(ic_r0.canonical(evidence).encode()).hexdigest()
    checks = {
        "acceptance_digest_current": acceptance["evidence_digest"] == canonical,
        "seed_matches": acceptance["seed"] == evidence["seed"],
        "scenario_count_matches": acceptance["scenario_count"] == len(evidence["scenarios"]),
        "external_validation_pending": acceptance["external_validation"] == "PENDING",
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-digest-links/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "evidence_digest": canonical,
                "checks": checks,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 digest links OK: acceptance references current evidence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
