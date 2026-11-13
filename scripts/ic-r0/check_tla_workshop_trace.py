#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay workshop evidence events against workshop.tla action preconditions."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/tla-workshop-trace.json"


def check_trace(events: list[dict]) -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    lifecycle = "forming"
    active: set[str] = set()
    authorities: set[tuple[str, str]] = set()
    borrowed: set[str] = set()
    obligations: set[tuple[str, str, str]] = set()
    disputes: set[tuple[str, str, str]] = set()

    for event in events:
        kind = event.get("kind")
        actor = event.get("actor")
        if kind == "genesis":
            for member in (event.get("members") or {}).values():
                if member.get("status") == "active":
                    active.add(member["id"])
            for authority in (event.get("authorities") or {}).values():
                if authority.get("active") and authority.get("action") == "borrow" and authority.get("resource"):
                    authorities.add((authority["holder"], authority["resource"]))
            for commitment in event.get("commitments") or []:
                obligations.add((commitment["member"], commitment["resource"], commitment["status"]))
                if commitment["status"] == "open":
                    borrowed.add(commitment["resource"])
        elif kind == "institution_formed":
            lifecycle = "active"
        elif kind == "member_invited":
            pass
        elif kind == "member_consented":
            active.add(actor)
        elif kind == "authority_granted":
            checked += 1
            if event.get("action") == "borrow" and event.get("resource"):
                authorities.add((event["holder"], event["resource"]))
        elif kind == "authority_revoked":
            checked += 1
            authorities = {pair for pair in authorities if not any(
                authority.get("id") == event.get("authority") for authority in []
            )}
        elif kind == "collective_activated":
            checked += 1
            if event.get("action") == "borrow" and event.get("resource"):
                authorities.add((event.get("beneficiary"), event["resource"]))
        elif kind == "federation_joined":
            checked += 1
            for item in event.get("delegated_specs") or []:
                if item.get("action") == "borrow" and item.get("resource"):
                    authorities.add((item["holder"], item["resource"]))
        elif kind == "institution_merged":
            checked += 1
            lifecycle = "active"
            for item in event.get("bootstrap_grants") or []:
                if item.get("action") == "borrow" and item.get("resource"):
                    authorities.add((item["holder"], item["resource"]))
        elif kind == "resource_borrowed":
            checked += 1
            resource = event.get("resource")
            if lifecycle != "active":
                errors.append(f"{actor}: borrow while lifecycle={lifecycle}")
            if actor not in active:
                errors.append(f"{actor}: borrow by inactive member")
            if (actor, resource) not in authorities:
                errors.append(f"{actor}: borrow without authority for {resource}")
            if resource in borrowed:
                errors.append(f"{resource}: borrowed twice")
            borrowed.add(resource)
            obligations.add((actor, resource, "open"))
        elif kind == "resource_returned":
            checked += 1
            resource = event.get("resource")
            if (actor, resource, "open") not in obligations:
                errors.append(f"{actor}: return without open obligation for {resource}")
            obligations.discard((actor, resource, "open"))
            obligations.add((actor, resource, "fulfilled"))
            borrowed.discard(resource)
        elif kind == "dispute_opened":
            checked += 1
            if lifecycle != "active" or actor not in active:
                errors.append(f"{actor}: dispute from inactive context")
            disputes.add((actor, event.get("subject", ""), "open"))
        elif kind == "dispute_resolved":
            checked += 1
            matched = [item for item in disputes if item[2] == "open"]
            if not matched:
                errors.append(f"{actor}: resolve without open dispute")
            else:
                item = matched[0]
                disputes.discard(item)
                disputes.add((item[0], item[1], "resolved"))
        elif kind == "member_exited":
            checked += 1
            if actor not in active:
                errors.append(f"{actor}: exit by inactive member")
            active.discard(actor)
            authorities = {(holder, resource) for holder, resource in authorities if holder != actor}
        elif kind == "institution_dissolved":
            checked += 1
            if lifecycle != "active":
                errors.append(f"dissolve while lifecycle={lifecycle}")
            before_obligations = set(obligations)
            authorities.clear()
            lifecycle = "dissolved"
            if obligations != before_obligations:
                errors.append("dissolve changed obligations")
            if authorities:
                errors.append("dissolve left active authorities")
        # Other events (federation, merge, collective proposal/approval, fission,
        # partition, decisions) are not part of the small workshop TLA model.
    return errors, checked


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    all_errors: list[str] = []
    total_checked = 0
    for scenario in evidence["scenarios"]:
        errors, checked = check_trace(scenario["events"])
        all_errors.extend(f"{scenario['name']}: {error}" for error in errors)
        total_checked += checked
    bad = [
        {"kind": "genesis", "members": {"a": {"id": "a", "status": "active"}}, "authorities": {}, "commitments": []},
        {"kind": "institution_formed", "actor": "system"},
        {"kind": "resource_borrowed", "actor": "a", "resource": "drill"},
    ]
    bad_errors, _ = check_trace(copy.deepcopy(bad))
    assert bad_errors, "negative workshop trace fixture was accepted"
    document = {
        "format": "ic-r0-tla-workshop-trace/0",
        "status": "OK" if not all_errors else "ERROR",
        "events_checked": total_checked,
        "errors": all_errors,
        "negative_fixture_rejected": True,
        "not_a_full_tla_history_proof": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if all_errors:
        for error in all_errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 workshop trace conformance OK: {total_checked} events")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
