#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent semantic checks for an exported v1-draft IR document.

This script deliberately does not import the simulator: it validates the document as
data, so it catches export/import assumptions that the same code path could share.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover
    print("jsonschema is required: python3 -m pip install jsonschema", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "docs/research/ic-r0/institution-ir-1-draft.schema.json"
DEFAULT = ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json"
OUT = ROOT / "docs/research/ic-r0/evidence/ir-semantics.json"


def unique(items: list[dict], field: str = "id") -> bool:
    values = [item[field] for item in items]
    return len(values) == len(set(values))


def check(document: dict) -> list[str]:
    errors: list[str] = []
    schema_errors = [error.message for error in Draft202012Validator(json.loads(SCHEMA.read_text())).iter_errors(document)]
    errors.extend(f"schema: {message}" for message in schema_errors)

    members = {item["id"]: item for item in document.get("membership", [])}
    resources = {item["id"]: item for item in document.get("resources", [])}
    authorities = {item["id"]: item for item in document.get("authorities", [])}
    commitments = {item["id"]: item for item in document.get("commitments", [])}
    disputes = {item["id"]: item for item in document.get("disputes", [])}
    grants = {item["id"]: item for item in document.get("collective_grants", [])}

    for name, items in [
        ("membership", list(members.values())),
        ("resources", list(resources.values())),
        ("authorities", list(authorities.values())),
        ("commitments", list(commitments.values())),
        ("disputes", list(disputes.values())),
        ("collective_grants", list(grants.values())),
    ]:
        if not unique(items):
            errors.append(f"duplicate {name} ids")

    for member in members.values():
        if member["status"] == "active" and not member["consent_record"].strip():
            errors.append(f"active member without consent: {member['id']}")
    for resource in resources.values():
        if resource["ownership"] == "private":
            if resource.get("owner_member") not in members:
                errors.append(f"private resource owner missing: {resource['id']}")
        if resource.get("custodian") is not None and resource["custodian"] not in members:
            errors.append(f"resource custodian is not a member: {resource['id']}")
    for authority in authorities.values():
        if authority["holder"] not in members:
            errors.append(f"authority holder is not a member: {authority['id']}")
        if authority["active"] and members[authority["holder"]]["status"] != "active":
            errors.append(f"active authority held by inactive member: {authority['id']}")
        if authority.get("revocable_by") is not None and authority["revocable_by"] not in members:
            errors.append(f"authority revocable_by is not a member: {authority['id']}")
    for commitment in commitments.values():
        if commitment["member"] not in members:
            errors.append(f"commitment member missing: {commitment['id']}")
        if commitment["resource"] not in resources:
            errors.append(f"commitment resource missing: {commitment['id']}")
        if commitment.get("authorization") is not None and commitment["authorization"] not in authorities:
            errors.append(f"commitment authorization missing: {commitment['id']}")
    for dispute in disputes.values():
        if dispute["complainant"] not in members:
            errors.append(f"dispute complainant missing: {dispute['id']}")
    for grant in grants.values():
        if grant["beneficiary"] not in members:
            errors.append(f"collective beneficiary missing: {grant['id']}")
        if not grant["holders"] or any(holder not in members for holder in grant["holders"]):
            errors.append(f"collective holder missing: {grant['id']}")
        if not 1 <= grant["threshold"] <= len(grant["holders"]):
            errors.append(f"collective threshold invalid: {grant['id']}")
        if any(approval not in grant["holders"] for approval in grant["approvals"]):
            errors.append(f"collective approval outside holders: {grant['id']}")
        authority = authorities.get(grant["id"])
        if grant["status"] == "active" and (authority is None or not authority["active"]):
            errors.append(f"active collective has no active authority: {grant['id']}")
        if grant["status"] == "pending" and authority is not None:
            errors.append(f"pending collective already has authority: {grant['id']}")
        if grant["status"] == "terminated" and authority is not None and authority["active"]:
            errors.append(f"terminated collective has active authority: {grant['id']}")
    if document.get("institution", {}).get("lifecycle") in {"dissolved", "fissioned"}:
        if any(authority["active"] for authority in authorities.values()):
            errors.append("terminated institution has active authorities")
    for commitment_id in document.get("retained_commitments", []):
        if commitment_id not in commitments:
            errors.append(f"retained commitment missing: {commitment_id}")
    successor_ids = set()
    for successor in document.get("successors", []):
        if successor["id"] in successor_ids:
            errors.append(f"duplicate successor id: {successor['id']}")
        successor_ids.add(successor["id"])
        if any(resource not in resources for resource in successor["resources"]):
            errors.append(f"successor references missing resource: {successor['id']}")
        if successor["authorities"]:
            errors.append(f"successor inherited authorities: {successor['id']}")
    federation = document.get("federation", {})
    delegated = federation.get("delegated_authorities", [])
    for authority_id in delegated:
        if authority_id not in authorities:
            errors.append(f"federation delegated authority missing: {authority_id}")
        elif federation.get("status") == "failed" and authorities[authority_id]["active"]:
            errors.append(f"failed federation has active delegated authority: {authority_id}")
    if federation.get("status") == "active" and not federation.get("parent"):
        errors.append("active federation has no parent")
    for conflict in document.get("conflicts", []):
        if conflict["resource"] not in resources:
            errors.append(f"conflict resource missing: {conflict['resource']}")
        if len(conflict["branches"]) < 2:
            errors.append(f"conflict needs at least two branches: {conflict['resource']}")
        if conflict["resolution"] not in {"OPEN_CONFLICT", "RESOLVED_BY_DECISION"}:
            errors.append(f"invalid conflict resolution: {conflict['resource']}")
        if conflict["resolution"] == "RESOLVED_BY_DECISION":
            if conflict.get("decided_by") not in members:
                errors.append(f"conflict decision needs a member: {conflict['resource']}")
            if not str(conflict.get("rationale", "")).strip():
                errors.append(f"conflict decision needs a rationale: {conflict['resource']}")
            if conflict.get("decision") not in {"adopt_left", "adopt_right", "split"}:
                errors.append(f"conflict decision invalid: {conflict['resource']}")
    for decision in document.get("merge_decisions", []):
        if decision["decision"] not in {"keep_separate", "merge_after_review"}:
            errors.append(f"invalid merge decision: {decision.get('candidate_id')}")
        if not decision["rationale"].strip():
            errors.append(f"merge decision missing rationale: {decision.get('candidate_id')}")
        if decision["recorded_by"] not in members:
            errors.append(f"merge decision recorder missing: {decision.get('candidate_id')}")
    return errors


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT
    document = json.loads(path.read_text())
    errors = check(document)
    if errors:
        print("IC-R0 IR semantic errors:", file=sys.stderr)
        for error in errors:
            print("-", error, file=sys.stderr)
        return 1
    # Negative fixture: active collective without an authority must be rejected.
    broken = copy.deepcopy(document)
    if broken.get("collective_grants"):
        grant_id = broken["collective_grants"][0]["id"]
        broken["collective_grants"][0]["status"] = "active"
        broken["collective_grants"][0]["approvals"] = []
        broken["authorities"] = [item for item in broken["authorities"] if item["id"] != grant_id]
        assert check(broken), "negative active-collective fixture was accepted"
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-ir-semantics/0",
                "document": str(path.relative_to(ROOT)),
                "status": "OK",
                "checks": [
                    "schema",
                    "unique ids",
                    "member consent",
                    "resource ownership/custody",
                    "authority membership/revocation",
                    "commitment references",
                    "dispute complainants",
                    "collective thresholds and status",
                    "merge decision rationale",
                ],
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 IR semantics OK: {path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
