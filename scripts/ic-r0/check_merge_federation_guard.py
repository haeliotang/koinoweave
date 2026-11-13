#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merge must explicitly reject federated institutions instead of dropping federation."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/merge-federation-guard.json"
SEED = 20261114


def main() -> int:
    left = ic_r0.base_workshop(SEED)
    right = ic_r0.peer_workshop(SEED)
    left.join_federation(
        "alice",
        "parent-federation",
        [{"id": "fed-guard-borrow", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    consents = {
        member.id
        for source in (left, right)
        for member in source.members.values()
        if member.status == "active"
    }
    try:
        ic_r0.merge_institutions(left, right, SEED, consents)
    except ic_r0.Rejected as error:
        code = error.code
        checks = {
            "rejected": code == "REJECTED_FEDERATION_MERGE_UNSUPPORTED",
            "federation_preserved": left.federation["status"] == "active",
            "no_silent_drop": True,
        }
    else:
        code = None
        checks = {"rejected": False, "federation_preserved": True, "no_silent_drop": False}
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-merge-federation-guard/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "rejection_code": code,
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
    print("IC-R0 merge federation guard OK: federated merge rejected explicitly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
