#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build illegal IR-state fixtures and require the semantic checker to reject them."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402

VALID = ROOT / "docs/research/ic-r0/evidence/exported-workshop.ir.json"
OUT = ROOT / "docs/research/ic-r0/evidence/illegal-ir-cases.json"



def build_cases(base: dict) -> dict:
    cases = {}

    no_consent = copy.deepcopy(base)
    no_consent["membership"][0]["consent_record"] = ""
    cases["active-member-without-consent"] = no_consent

    no_owner = copy.deepcopy(base)
    private = next(item for item in no_owner["resources"] if item["ownership"] == "private")
    private.pop("owner_member", None)
    cases["private-resource-without-owner"] = no_owner

    exited_authority = copy.deepcopy(base)
    holder = exited_authority["authorities"][0]["holder"]
    for member in exited_authority["membership"]:
        if member["id"] == holder:
            member["status"] = "exited"
    cases["active-authority-held-by-exited-member"] = exited_authority

    missing_auth = copy.deepcopy(base)
    if missing_auth["commitments"]:
        missing_auth["commitments"][0]["authorization"] = "missing-authority"
    else:
        missing_auth["commitments"].append(
            {"id": "illegal-open", "member": "bob", "resource": "drill", "kind": "borrow", "status": "open", "authorization": "missing-authority"}
        )
    cases["open-commitment-missing-authorization"] = missing_auth

    active_collective = copy.deepcopy(base)
    if active_collective["collective_grants"]:
        grant_id = active_collective["collective_grants"][0]["id"]
        active_collective["authorities"] = [item for item in active_collective["authorities"] if item["id"] != grant_id]
    cases["active-collective-without-authority"] = active_collective

    dissolved = copy.deepcopy(base)
    dissolved["institution"]["lifecycle"] = "dissolved"
    cases["dissolved-with-active-authority"] = dissolved

    bad_conflict = copy.deepcopy(base)
    bad_conflict["conflicts"] = [{"resource": "missing", "branches": ["a", "b"], "resolution": "OPEN_CONFLICT"}]
    cases["conflict-references-missing-resource"] = bad_conflict

    bad_decision = copy.deepcopy(base)
    bad_decision["conflicts"] = [
        {
            "resource": "drill",
            "branches": ["left", "right"],
            "resolution": "RESOLVED_BY_DECISION",
            "decision": "adopt_left",
            "decided_by": "nobody",
            "rationale": " ",
        }
    ]
    cases["resolved-conflict-without-valid-decision"] = bad_decision

    bad_successor = copy.deepcopy(base)
    bad_successor["successors"] = [{"id": "successor-x", "resources": ["missing"], "authorities": []}]
    cases["successor-references-missing-resource"] = bad_successor

    inherited = copy.deepcopy(base)
    inherited["successors"] = [{"id": "successor-x", "resources": [], "authorities": ["auth-borrow-bob"]}]
    cases["successor-inherits-authority"] = inherited

    duplicate_successor = copy.deepcopy(base)
    duplicate_successor["successors"] = [
        {"id": "successor-x", "resources": [], "authorities": []},
        {"id": "successor-x", "resources": [], "authorities": []},
    ]
    cases["duplicate-successor-id"] = duplicate_successor

    bad_federation = copy.deepcopy(base)
    bad_federation["federation"] = {"status": "active", "parent": None, "delegated_authorities": []}
    cases["active-federation-without-parent"] = bad_federation

    failed_federation = copy.deepcopy(base)
    failed_federation["federation"] = {"status": "failed", "parent": "p", "delegated_authorities": ["missing"]}
    cases["failed-federation-missing-delegated"] = failed_federation

    bad_retained = copy.deepcopy(base)
    bad_retained["retained_commitments"] = ["missing-commitment"]
    cases["retained-commitment-missing"] = bad_retained

    decision = copy.deepcopy(base)
    decision["merge_decisions"][0]["rationale"] = " "
    cases["merge-decision-without-rationale"] = decision

    return cases


def main() -> int:
    base = json.loads(VALID.read_text())
    assert not check_ir_semantics.check(base), "valid fixture unexpectedly rejected"
    cases = build_cases(base)

    results = []
    for name, document in cases.items():
        errors = check_ir_semantics.check(document)
        if not errors:
            print(f"illegal case was accepted: {name}", file=sys.stderr)
            return 1
        results.append({"case": name, "rejected": True, "errors": errors})
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-illegal-states/0",
                "status": "OK",
                "case_count": len(results),
                "cases": results,
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 illegal-state fixtures OK: {len(results)} cases rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
