#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Randomized multi-community merge/fission fuzz."""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fuzz-multi.json"
SEEDS = list(range(1, 11))
STEPS = 20


def run_seed(seed: int) -> dict:
    rng = random.Random(seed * 1009)
    left = ic_r0.base_workshop(seed)
    peer = ic_r0.peer_workshop(seed)
    initial_disputes = {dispute.id for dispute in left.disputes}
    # Seed both sides with a small amount of state.
    left.borrow("bob", "drill")
    left.dispute("carla", "left fuzz")
    left_conflict = {"resource": "drill", "branches": ["left-a", "left-b"], "resolution": "OPEN_CONFLICT"}
    left.conflicts.append(left_conflict)
    left.emit("partition_merged", "system", conflict=dict(left_conflict))
    peer.borrow("frank", "kiln")
    peer.dispute("judy", "right fuzz")
    peer_conflict = {"resource": "kiln", "branches": ["right-a", "right-b"], "resolution": "OPEN_CONFLICT"}
    peer.conflicts.append(peer_conflict)
    peer.emit("partition_merged", "system", conflict=dict(peer_conflict))
    left.propose_collective("alice", "cg-left", "bob", ["alice", "bob", "carla"], 2, "borrow", "saw")
    left.approve_collective("alice", "cg-left")
    left.approve_collective("bob", "cg-left")
    peer.propose_collective("frank", "cg-right", "grace", ["frank", "grace", "judy"], 2, "borrow", "kiln")
    peer.approve_collective("frank", "cg-right")
    peer.approve_collective("grace", "cg-right")
    expected_disputes = {
        f"left:{dispute.id}" for dispute in left.disputes
    } | {f"right:{dispute.id}" for dispute in peer.disputes}
    consents = {
        member.id
        for source in (left, peer)
        for member in source.members.values()
        if member.status == "active"
    }
    merged = ic_r0.merge_institutions(
        left,
        peer,
        seed,
        consents,
        bootstrap_grants=[
            {"id": f"fuzz-multi-{seed}-bob-saw", "holder": "bob", "action": "borrow", "resource": "saw"},
            {"id": f"fuzz-multi-{seed}-alice-fission", "holder": "alice", "action": "fission"},
        ],
    )
    institution = merged
    merged_conflicts = {(item["resource"], item["resolution"]) for item in institution.conflicts}
    if (left_conflict["resource"], "OPEN_CONFLICT") not in merged_conflicts:
        raise AssertionError(f"seed={seed} merge dropped left conflict")
    if (peer_conflict["resource"], "OPEN_CONFLICT") not in merged_conflicts:
        raise AssertionError(f"seed={seed} merge dropped right conflict")
    expected_grants = {"left:cg-left", "right:cg-right"}
    if not expected_grants <= set(institution.collective_grants):
        raise AssertionError(f"seed={seed} merge dropped collective grants")
    if any(institution.collective_grants[grant_id].status != "terminated" for grant_id in expected_grants):
        raise AssertionError(f"seed={seed} merged grant not terminated")
    merged_disputes = {item.id for item in institution.disputes}
    if not expected_disputes <= merged_disputes:
        raise AssertionError(f"seed={seed} merge dropped disputes: {expected_disputes - merged_disputes}")
    executed = 0
    rejections = 0
    for _ in range(STEPS):
        if institution.lifecycle != "active":
            break
        active = [m for m, member in institution.members.items() if member.status == "active"]
        open_commitments = [c for c in institution.commitments if c.status == "open"]
        open_disputes = [d for d in institution.disputes if d.status == "open"]
        options = ["borrow", "dispute", "collective", "grant"]
        if open_commitments:
            options.append("return")
        if open_disputes:
            options.append("resolve")
        if active:
            options.append("exit")
        options.extend(["fission", "dissolve"])
        action = rng.choice(options)
        try:
            if action == "borrow":
                institution.borrow(rng.choice(active or ["bob"]), rng.choice(list(institution.resources)))
            elif action == "return":
                commitment = rng.choice(open_commitments)
                institution.return_tool(commitment.member, commitment.resource)
            elif action == "dispute":
                institution.dispute(rng.choice(active or ["carla"]), rng.choice(["drill", "saw", "schedule"]))
            elif action == "resolve":
                institution.resolve_dispute("alice", rng.choice(open_disputes).id)
            elif action == "exit":
                member = rng.choice(active)
                if member != "alice":
                    institution.exit_member(member, member)
            elif action == "grant":
                institution.grant(
                    "alice", f"fuzz-multi-{seed}-auth-{executed}", rng.choice(active or ["bob"]), "borrow", "saw"
                )
            elif action == "collective":
                holders = rng.sample(active, min(3, len(active))) if active else ["alice"]
                threshold = 1 if len(holders) == 1 else rng.randint(1, len(holders))
                institution.propose_collective(
                    "alice", f"fuzz-multi-{seed}-collective-{executed}", rng.choice(active or holders),
                    holders, threshold, "borrow", "saw",
                )
                institution.approve_collective(rng.choice(holders), f"fuzz-multi-{seed}-collective-{executed}")
            elif action == "fission":
                before_obligations = {c.id for c in institution.commitments if c.status == "open"}
                commons = [
                    resource.id for resource in institution.resources.values()
                    if resource.ownership == "commons" and resource.status == "available"
                ]
                if commons:
                    institution.fission("alice", {resource: f"successor-{index + 1}" for index, resource in enumerate(commons)})
                    if not before_obligations <= {c.id for c in institution.commitments if c.status == "open"}:
                        raise AssertionError(f"seed={seed} fission dropped open obligations")
                    break
            elif action == "dissolve":
                before_obligations = {c.id for c in institution.commitments if c.status == "open"}
                institution.dissolve("alice")
                if not before_obligations <= {c.id for c in institution.commitments if c.status == "open"}:
                    raise AssertionError(f"seed={seed} dissolve dropped open obligations")
                break
            executed += 1
        except ic_r0.Rejected:
            rejections += 1
        checks = institution.check_invariants(initial_disputes)
        if not all(checks.values()):
            raise AssertionError(f"seed={seed} step={executed} invariants: {checks}")
    # A collective grant and its activated authority intentionally share one id.
    ids = (
        list(institution.authorities)
        + [item.id for item in institution.commitments]
        + [item.id for item in institution.disputes]
        + [grant_id for grant_id in institution.collective_grants if grant_id not in institution.authorities]
    )
    if len(ids) != len(set(ids)):
        raise AssertionError(f"seed={seed} duplicate merged ids")
    rebuilt = ic_r0.replay_trace(institution.events, seed)
    if rebuilt.state_hash() != institution.state_hash():
        raise AssertionError(f"seed={seed} replay mismatch")
    document = ic_r0.export_ir(institution)
    semantic_errors = check_ir_semantics.check(document)
    if semantic_errors:
        raise AssertionError(f"seed={seed} merged IR semantic errors: {semantic_errors}")
    plan = ic_r0.compile_institution(document)
    if plan["status"] != "SIMULATION_PLAN_ONLY" or plan["production_usable"] is not False:
        raise AssertionError(f"seed={seed} merged state not compilable: {plan['status']}")
    final_disputes = {item.id for item in institution.disputes}
    if not expected_disputes <= final_disputes:
        raise AssertionError(f"seed={seed} post-merge actions dropped disputes: {expected_disputes - final_disputes}")
    final_conflicts = {(item["resource"], item["resolution"]) for item in institution.conflicts}
    for conflict in (left_conflict, peer_conflict):
        if (conflict["resource"], "OPEN_CONFLICT") not in final_conflicts:
            raise AssertionError(f"seed={seed} post-merge actions dropped conflict: {conflict['resource']}")
    return {
        "seed": seed,
        "executed": executed,
        "rejections": rejections,
        "lifecycle": institution.lifecycle,
        "events": len(institution.events),
        "unique_ids": len(ids),
        "replay_ok": True,
        "termination_obligations_retained": True,
        "compiler_plan_only": True,
        "semantic_audit_ok": True,
    }


def main() -> int:
    runs = [run_seed(seed) for seed in SEEDS]
    document = {
        "format": "ic-r0-fuzz-multi/0",
        "status": "OK",
        "seeds": SEEDS,
        "steps_per_seed": STEPS,
        "runs": runs,
        "scope": "SIMULATION_ONLY; random merge/fission policy",
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 multi-community fuzz OK: {len(runs)} seeds, invariants/replay/ids hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
