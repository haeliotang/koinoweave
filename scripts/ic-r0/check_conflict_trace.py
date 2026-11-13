#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay conflict events against the conflict.tla action ordering."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/conflict-trace.json"


def check_events(events: list[dict], members: set[str]) -> tuple[list[str], int, int]:
    errors: list[str] = []
    conflicts: dict[str, dict] = {}
    decisions = 0
    for event in events:
        kind = event.get("kind")
        if kind == "partition_merged":
            conflict = event.get("conflict") or {}
            resource = conflict.get("resource")
            if resource in conflicts:
                errors.append(f"{resource}: conflict recorded twice")
            else:
                conflicts[resource] = {"status": "open"}
        elif kind == "conflict_decision_recorded":
            resource = event.get("resource")
            conflict = conflicts.get(resource)
            if conflict is None:
                errors.append(f"{resource}: decision without recorded conflict")
                continue
            if conflict["status"] != "open":
                errors.append(f"{resource}: decision on non-open conflict")
            actor = event.get("actor")
            if actor not in members:
                errors.append(f"{resource}: decider is not a member")
            if event.get("decision") not in {"adopt_left", "adopt_right", "split"}:
                errors.append(f"{resource}: invalid decision")
            if not str(event.get("rationale", "")).strip():
                errors.append(f"{resource}: missing rationale")
            conflict["status"] = "resolved"
            decisions += 1
    return errors, len(conflicts), decisions


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    all_errors: list[str] = []
    total_conflicts = 0
    total_decisions = 0
    for scenario in evidence["scenarios"]:
        members = {member["id"] for member in scenario["state"]["members"].values()}
        relevant = [
            event for event in scenario["events"]
            if event["kind"] in {"partition_merged", "conflict_decision_recorded"}
        ]
        errors, conflicts, decisions = check_events(relevant, members)
        all_errors.extend(f"{scenario['name']}: {error}" for error in errors)
        total_conflicts += conflicts
        total_decisions += decisions
    bad = [
        {"kind": "conflict_decision_recorded", "actor": "alice", "resource": "drill",
         "decision": "adopt_left", "rationale": "x"},
    ]
    bad_errors, _, _ = check_events(copy.deepcopy(bad), {"alice"})
    assert bad_errors, "negative conflict trace fixture was accepted"
    document = {
        "format": "ic-r0-conflict-trace/0",
        "status": "OK" if not all_errors else "ERROR",
        "conflicts_seen": total_conflicts,
        "decisions_seen": total_decisions,
        "errors": all_errors,
        "negative_fixture_rejected": True,
        "not_a_full_tla_history_proof": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if all_errors:
        for error in all_errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 conflict trace OK: {total_conflicts} conflicts, {total_decisions} decisions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
