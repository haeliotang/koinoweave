#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit recorded operation -> event -> authorization -> scenario traceability."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/traceability.json"
INVARIANTS = ROOT / "docs/research/ic-r0/invariants.md"
NON_PLAN_SCENARIOS = {
    "IC0-S7": ["dissolution_private_property"],
    "IC0-S16": ["merge_member_collision", "merge_resource_collision"],
    "IC0-S17": ["multi_community_cycle"],
    "IC0-S20": ["ir_roundtrip"],
    "IC0-S21": ["baseline"],
    "IC0-S23": ["collective_beneficiary_exit"],
}
NON_PLAN_ARTIFACTS = {
    "IC0-S25": "termination-semantics.json",
    "IC0-S26": "founder-exit-gap.json",
}
NON_PLAN_INVARIANTS = {
    "IC0-S7": "dissolution postcondition: post-dissolution mutations rejected",
    "IC0-S16": "merge collision scenarios: overlapping ids rejected",
    "IC0-S17": "multi-community cycle: fission/dissolution terminates grants",
    "IC0-S20": "state/export equality: grants and merge decisions hashed",
    "IC0-S21": "export consistency: every grant/decision appears in v1 IR",
    "IC0-S23": "collective beneficiary exit scenario",
    "IC0-S25": "termination semantics: obligations retained, plan-only",
    "IC0-S26": "founder exit: direct succession blocked, collective recovery works",
}

# Every operation states the event kinds, authorization source, scenarios and
# assumptions that make its recorded result traceable.
OPERATIONS = {
    "form": {
        "events": ["genesis", "member_consented", "institution_formed"],
        "authorization": "five explicit consent records",
        "scenarios": ["baseline", "lifecycle_closure", "lab_run"],
        "assumptions": ["consent is record-level; cryptography is external"],
    },
    "grant": {
        "events": ["authority_granted"],
        "authorization": "actor holds active grant authority",
        "scenarios": ["baseline", "revocation_prospective", "founder_exit_collective_recovery"],
        "assumptions": ["grant scope is a simple action/resource pair"],
    },
    "revoke": {
        "events": ["authority_revoked"],
        "authorization": "actor holds active revoke authority",
        "scenarios": ["revocation_prospective", "grant_revoke"],
        "assumptions": ["past valid commitments are not invalidated"],
    },
    "borrow": {
        "events": ["resource_borrowed"],
        "authorization": "matching active borrow authority recorded on the commitment",
        "scenarios": ["baseline", "unauthorized_transfer", "merge_communities"],
        "assumptions": ["resource availability is machine-checked; physical custody is external"],
    },
    "return": {
        "events": ["resource_returned"],
        "authorization": "member owns an open commitment",
        "scenarios": ["baseline", "lifecycle_closure"],
        "assumptions": ["return means recorded hand-back, not physical inspection"],
    },
    "invite": {
        "events": ["member_invited"],
        "authorization": "active inviter",
        "scenarios": ["forged_consent"],
        "assumptions": ["invitation is not consent"],
    },
    "consent": {
        "events": ["member_consented"],
        "authorization": "consent actor must equal the member",
        "scenarios": ["forged_consent"],
        "assumptions": ["record level; authenticity is external"],
    },
    "dispute": {
        "events": ["dispute_opened"],
        "authorization": "active member",
        "scenarios": ["baseline", "majority_erases_dissent"],
        "assumptions": ["subject need not be machine-verifiable"],
    },
    "resolve_dispute": {
        "events": ["dispute_resolved"],
        "authorization": "active resolve authority",
        "scenarios": ["baseline", "lifecycle_closure"],
        "assumptions": ["resolution content is an input, not a fairness judgment"],
    },
    "record_conflict": {
        "events": ["partition_merged"],
        "authorization": "active institution; conflict is recorded, never auto-resolved",
        "scenarios": ["partition_conflict", "conflict_decision"],
        "assumptions": ["branches are recorded as data; no automatic merge"],
    },
    "resolve_conflict": {
        "events": ["conflict_decision_recorded"],
        "authorization": "active resolve authority",
        "scenarios": ["conflict_decision"],
        "assumptions": ["decision and rationale are human inputs, not machine fairness judgments"],
    },
    "exit_member": {
        "events": ["member_exited"],
        "authorization": "self-exit only",
        "scenarios": ["founder_exit", "exit_with_obligation"],
        "assumptions": ["open obligations are retained; real exit may have legal effects"],
    },
    "dissolve": {
        "events": ["institution_dissolved"],
        "authorization": "active dissolve authority",
        "scenarios": ["dissolution_private_property", "lifecycle_closure", "founder_exit_collective_recovery"],
        "assumptions": ["private ownership and obligations are retained"],
    },
    "fission": {
        "events": ["institution_fissioned"],
        "authorization": "active fission authority with explicit allocation",
        "scenarios": ["fission", "multi_community_cycle"],
        "assumptions": ["successors inherit no authority"],
    },
    "join_federation": {
        "events": ["federation_joined"],
        "authorization": "active grant authority and explicit delegated list",
        "scenarios": ["federation_failure"],
        "assumptions": ["parent is a model-level authority source"],
    },
    "federation_failure": {
        "events": ["federation_failed"],
        "authorization": "external failure event",
        "scenarios": ["federation_failure"],
        "assumptions": ["local authorities remain; delegated parent authorities die"],
    },
    "partition_merge": {
        "events": ["partition_merged"],
        "authorization": "system-level merge of offline branches",
        "scenarios": ["partition_conflict"],
        "assumptions": ["conflict is retained instead of inventing one global winner"],
    },
    "collective_grant": {
        "events": ["collective_proposed", "collective_approved", "collective_activated"],
        "authorization": "named holders reach the recorded threshold",
        "scenarios": ["collective_grant", "collective_holder_exit", "collective_founder_exit", "collective_pending_founder_exit", "collective_beneficiary_exit", "multi_community_cycle", "founder_exit_collective_recovery"],
        "assumptions": ["threshold approval is model-level, not a signature"],
    },
    "merge_preflight": {
        "events": [],
        "authorization": "explicit human decisions over semantic candidates",
        "scenarios": ["merge_semantic_preflight"],
        "assumptions": ["preflight never merges automatically; decisions are research inputs"],
    },
    "ir_roundtrip": {
        "events": [],
        "authorization": "none; export/import projection",
        "scenarios": ["ir_roundtrip"],
        "assumptions": ["structural equality, not real-world truth"],
    },
    "ir_export": {
        "events": [],
        "authorization": "none; projection only",
        "scenarios": ["ir_export"],
        "assumptions": ["export does not sign or execute"],
    },
    "merge_decision": {
        "events": ["merge_decision_recorded"],
        "authorization": "active member; explicit decision and rationale",
        "scenarios": ["merge_semantic_decision_record"],
        "assumptions": ["recorded decision is audit evidence, not proof of truth"],
    },
    "merge": {
        "events": ["institution_merged"],
        "authorization": "explicit consent set plus optional bootstrap compact",
        "scenarios": ["merge_communities", "merge_member_collision", "merge_resource_collision", "multi_community_cycle"],
        "assumptions": ["no automatic authority inheritance; bootstrap can be use-limited"],
    },
    "recovery": {
        "events": [],
        "authorization": "event-trace replay only",
        "scenarios": ["recovery", "recovery_corrupt"],
        "assumptions": ["unknown events block recovery with BLOCKED_CORRUPT_HISTORY"],
    },
    "portability": {
        "events": [],
        "authorization": "snapshot digest plus event replay comparison",
        "scenarios": ["portability_migration"],
        "assumptions": ["integrity digest is not authenticity or authority to act"],
    },
}

META_EVENTS = {"genesis"}


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    scenarios = {item["name"]: item for item in evidence["scenarios"]}
    observed = {event["kind"] for item in scenarios.values() for event in item["events"]}
    mapped_events = {kind for operation in OPERATIONS.values() for kind in operation["events"]}
    unmapped = sorted(observed - mapped_events - META_EVENTS)
    if unmapped:
        raise SystemExit(f"unmapped observed event kinds: {unmapped}")

    for name, operation in OPERATIONS.items():
        for scenario in operation["scenarios"]:
            if scenario not in scenarios:
                raise SystemExit(f"{name}: referenced scenario missing: {scenario}")
        for event_kind in operation["events"]:
            if event_kind not in observed and operation["scenarios"]:
                raise SystemExit(f"{name}: declared event never observed: {event_kind}")

    borrow_events = [
        event
        for item in scenarios.values()
        for event in item["events"]
        if event["kind"] == "resource_borrowed"
    ]
    if not borrow_events:
        raise SystemExit("no resource_borrowed event found")
    if any(not event.get("authorization") for event in borrow_events):
        raise SystemExit("a resource_borrowed event has no authorization reference")

    ir_example = ROOT / "docs/research/ic-r0/examples/workshop.ir.json"
    compiler = ic_r0.compile_institution(json.loads(ir_example.read_text()))
    assert compiler["status"] == "SIMULATION_PLAN_ONLY"
    assert compiler["production_usable"] is False
    plan_events = {kind for step in compiler["plan"] for kind in step["event_kinds"]}
    assert plan_events <= (mapped_events | META_EVENTS), plan_events - (mapped_events | META_EVENTS)
    assert all(step.get("authorization") for step in compiler["plan"])
    registry = set(re.findall(r"IC0-S\d+", INVARIANTS.read_text()))
    plan_invariants = {invariant for step in compiler["plan"] for invariant in step.get("invariants", [])}
    unknown_invariants = sorted(plan_invariants - registry)
    assert not unknown_invariants, f"plan references unknown invariants: {unknown_invariants}"
    uncovered = sorted((registry - plan_invariants) - set(NON_PLAN_INVARIANTS))
    assert not uncovered, f"invariants lack plan or non-plan coverage: {uncovered}"
    scenario_names = {item["name"] for item in evidence["scenarios"]}
    for invariant, names in NON_PLAN_SCENARIOS.items():
        missing = sorted(set(names) - scenario_names)
        assert not missing, f"{invariant} non-plan scenario missing: {missing}"
    for invariant, name in NON_PLAN_ARTIFACTS.items():
        artifact = json.loads((ROOT / "docs/research/ic-r0/evidence" / name).read_text())
        assert artifact.get("status") == "OK", f"{invariant} artifact not OK: {name}"
    document = {
        "format": "ic-r0-traceability/0",
        "status": "PARTIAL_SIMULATION",
        "coverage": {
            "operations": len(OPERATIONS),
            "observed_event_kinds": sorted(observed),
            "mapped_event_kinds": sorted(mapped_events | META_EVENTS),
            "unmapped_event_kinds": unmapped,
            "borrow_events_with_authorization": len(borrow_events),
            "compiler_plan_steps": len(compiler["plan"]),
            "compiler_plan_events_mapped": True,
            "invariant_registry": len(registry),
            "invariants_plan_mapped": len(plan_invariants),
            "invariants_non_plan_mapped": len(NON_PLAN_INVARIANTS),
            "invariants_uncovered": uncovered,
            "non_plan_invariants": NON_PLAN_INVARIANTS,
            "non_plan_scenarios": NON_PLAN_SCENARIOS,
            "non_plan_artifacts": NON_PLAN_ARTIFACTS,
        },
        "operations": OPERATIONS,
        "not_claimed": [
            "cryptographic proof that an authorization was signed by the named human",
            "real-world legal effect",
            "external validation of fairness or consent",
        ],
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(
        f"IC-R0 traceability OK: {len(OPERATIONS)} operations, "
        f"{len(observed)} observed event kinds, {len(borrow_events)} borrow auth refs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
