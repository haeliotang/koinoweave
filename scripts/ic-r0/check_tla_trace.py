#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay collective evidence events against the collective TLA action semantics."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/tla-trace-conformance.json"


def check_events(events: list[dict]) -> tuple[list[str], int, int]:
    errors: list[str] = []
    grants: dict[str, dict] = {}
    activations = 0
    for event in events:
        kind = event.get("kind")
        if kind == "collective_proposed":
            grant_id = event["grant"]
            if grant_id in grants:
                errors.append(f"{grant_id}: proposed twice")
            grants[grant_id] = {
                "threshold": int(event["threshold"]),
                "holders": list(event["holders"]),
                "approvals": set(),
                "active": False,
            }
        elif kind == "collective_approved":
            grant_id = event["grant"]
            grant = grants.get(grant_id)
            if grant is None:
                errors.append(f"{grant_id}: approval before proposal")
                continue
            if grant["active"]:
                errors.append(f"{grant_id}: approval after activation")
            actor = event["actor"]
            if actor not in grant["holders"]:
                errors.append(f"{grant_id}: approval from non-holder {actor}")
            grant["approvals"].add(actor)
        elif kind == "collective_activated":
            grant_id = event["grant"]
            grant = grants.get(grant_id)
            if grant is None:
                errors.append(f"{grant_id}: activation before proposal")
                continue
            if grant["active"]:
                errors.append(f"{grant_id}: activated twice")
            if len(grant["approvals"]) < grant["threshold"]:
                errors.append(f"{grant_id}: activated below threshold")
            grant["active"] = True
            activations += 1
    return errors, len(grants), activations


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    total_errors: list[str] = []
    grants = 0
    activations = 0
    for scenario in evidence["scenarios"]:
        collective_events = [
            event for event in scenario["events"]
            if event["kind"] in {"collective_proposed", "collective_approved", "collective_activated"}
        ]
        errors, count, active = check_events(collective_events)
        total_errors.extend(f"{scenario['name']}: {error}" for error in errors)
        grants += count
        activations += active

    bad = [
        {"kind": "collective_proposed", "grant": "bad", "threshold": 2, "holders": ["a", "b"]},
        {"kind": "collective_activated", "grant": "bad"},
    ]
    bad_errors, _, _ = check_events(copy.deepcopy(bad))
    assert bad_errors, "negative TLA trace fixture was accepted"

    document = {
        "format": "ic-r0-tla-trace/0",
        "status": "OK" if not total_errors else "ERROR",
        "scenarios": len(evidence["scenarios"]),
        "collective_grants_seen": grants,
        "activations_seen": activations,
        "errors": total_errors,
        "negative_fixture_rejected": True,
        "not_a_full_tla_proof": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if total_errors:
        for error in total_errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 TLA trace conformance OK: {grants} grants, {activations} activations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
