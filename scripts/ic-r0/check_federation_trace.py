#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay federation events and verify delegated authority shutdown."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/federation-trace.json"


def check_events(events: list[dict], final_authorities: dict) -> tuple[list[str], int]:
    errors: list[str] = []
    delegated: set[str] = set()
    failed = False
    failures = 0
    for event in events:
        if event.get("kind") == "federation_joined":
            delegated.update(event.get("delegated") or [])
        elif event.get("kind") == "federation_failed":
            deactivated = set(event.get("delegated_deactivated") or [])
            if not deactivated <= delegated:
                errors.append("deactivated authority was never delegated")
            if deactivated != delegated:
                errors.append("failure did not deactivate exactly the delegated set")
            if event.get("local_authorities_preserved") is not True:
                errors.append("failure did not assert local authority preservation")
            failed = True
            failures += 1
    if failed:
        for authority_id in delegated:
            authority = final_authorities.get(authority_id)
            if authority is None:
                errors.append(f"delegated authority missing: {authority_id}")
            elif authority.get("active"):
                errors.append(f"delegated authority still active: {authority_id}")
        for authority_id, authority in final_authorities.items():
            if authority.get("source", "").startswith("federation:") and authority.get("active"):
                errors.append(f"federation authority still active: {authority_id}")
    return errors, failures


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    errors: list[str] = []
    total_failures = 0
    scenarios = 0
    for scenario in evidence["scenarios"]:
        events = [event for event in scenario["events"] if event.get("kind", "").startswith("federation_")]
        if not events:
            continue
        scenarios += 1
        final_authorities = scenario["state"]["authorities"]
        found, failures = check_events(events, final_authorities)
        errors.extend(f"{scenario['name']}: {error}" for error in found)
        total_failures += failures
    bad = [
        {"kind": "federation_joined", "delegated": ["delegated-x"]},
        {"kind": "federation_failed", "delegated_deactivated": [], "local_authorities_preserved": True},
    ]
    bad_errors, _ = check_events(copy.deepcopy(bad), {})
    assert bad_errors, "negative federation trace fixture was accepted"
    document = {
        "format": "ic-r0-federation-trace/0",
        "status": "OK" if not errors else "ERROR",
        "scenarios_with_federation": scenarios,
        "failures_seen": total_failures,
        "errors": errors,
        "negative_fixture_rejected": True,
        "not_a_full_tla_history_proof": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 federation trace OK: {scenarios} scenarios, {total_failures} failures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
