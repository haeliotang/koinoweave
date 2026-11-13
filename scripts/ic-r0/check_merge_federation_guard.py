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


def attempt(left: ic_r0.Institution, right: ic_r0.Institution) -> dict:
    consents = {
        member.id
        for source in (left, right)
        for member in source.members.values()
        if member.status == "active"
    }
    try:
        ic_r0.merge_institutions(left, right, SEED, consents)
    except ic_r0.Rejected as error:
        return {
            "rejected": error.code == "REJECTED_FEDERATION_MERGE_UNSUPPORTED",
            "rejection_code": error.code,
        }
    return {"rejected": False, "rejection_code": None}


def main() -> int:
    left = ic_r0.base_workshop(SEED)
    right = ic_r0.peer_workshop(SEED)
    left.join_federation(
        "alice",
        "parent-federation",
        [{"id": "fed-guard-borrow", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    left_result = attempt(left, right)

    left_normal = ic_r0.base_workshop(SEED)
    right_federated = ic_r0.peer_workshop(SEED)
    right_federated.join_federation(
        "frank",
        "peer-parent",
        [{"id": "peer-fed-guard", "holder": "grace", "action": "borrow", "resource": "kiln"}],
    )
    right_result = attempt(left_normal, right_federated)

    failed_left = ic_r0.base_workshop(SEED)
    failed_left.join_federation(
        "alice",
        "failed-parent",
        [{"id": "failed-fed-borrow", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    failed_left.federation_failure()
    failed_result = attempt(failed_left, ic_r0.peer_workshop(SEED))
    code = left_result["rejection_code"]
    checks = {
        "left_rejected": left_result["rejected"],
        "right_rejected": right_result["rejected"],
        "failed_federation_rejected": failed_result["rejected"],
        "left_federation_preserved": left.federation["status"] == "active",
        "right_federation_preserved": right_federated.federation["status"] == "active",
        "no_silent_drop": left_result["rejected"]
        and right_result["rejected"]
        and failed_result["rejected"],
    }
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
