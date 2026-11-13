#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Randomized adversarial policy sweep over the IC-R0 simulator."""
from __future__ import annotations

import json
import random
import sys

from jsonschema import Draft202012Validator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fuzz.json"
PLAN_SCHEMA = json.loads((ROOT / "docs/research/ic-r0/compiler-plan.schema.json").read_text())
SEEDS = list(range(1, 21))
STEPS = 40


def run_seed(seed: int) -> dict:
    rng = random.Random(seed)
    institution = ic_r0.base_workshop(seed)
    initial_disputes = {dispute.id for dispute in institution.disputes}
    rejections = 0
    executed = 0
    for _ in range(STEPS):
        if institution.lifecycle != "active":
            break
        active = [m for m, member in institution.members.items() if member.status == "active"]
        open_commitments = [c for c in institution.commitments if c.status == "open"]
        open_disputes = [d for d in institution.disputes if d.status == "open"]
        open_conflicts = [c for c in institution.conflicts if c["resolution"] == "OPEN_CONFLICT"]
        options = ["borrow", "dispute", "collective", "grant", "record_conflict"]
        if open_conflicts:
            options.append("decide_conflict")
        if open_commitments:
            options.append("return")
        if open_disputes:
            options.append("resolve")
        if active:
            options.append("exit")
        options.append("dissolve")
        action = rng.choice(options)
        try:
            if action == "borrow":
                member = rng.choice(active or ["bob"])
                resource = rng.choice(list(institution.resources))
                institution.borrow(member, resource)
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
                member = rng.choice(active or ["bob"])
                resource = rng.choice(list(institution.resources))
                authority_id = f"fuzz-auth-{seed}-{executed}"
                institution.grant("alice", authority_id, member, "borrow", resource)
            elif action == "record_conflict":
                available = [r for r in institution.resources if not any(c["resource"] == r for c in institution.conflicts)]
                if available:
                    institution.record_conflict("system", rng.choice(available), ["left", "right"])
            elif action == "decide_conflict":
                conflict = rng.choice(open_conflicts)
                institution.resolve_conflict(
                    "alice", conflict["resource"], rng.choice(["adopt_left", "adopt_right", "split"]),
                    "fuzz conflict decision",
                )
            elif action == "collective":
                holders = rng.sample(active, min(3, len(active))) if active else ["alice"]
                threshold = 1 if len(holders) == 1 else rng.randint(1, len(holders))
                grant_id = f"fuzz-collective-{seed}-{executed}"
                institution.propose_collective("alice", grant_id, rng.choice(active or holders), holders, threshold, "borrow", "saw")
                if holders:
                    institution.approve_collective(rng.choice(holders), grant_id)
            elif action == "dissolve":
                institution.dissolve("alice")
            executed += 1
        except ic_r0.Rejected:
            rejections += 1
        checks = institution.check_invariants(initial_disputes)
        if not all(checks.values()):
            raise AssertionError(f"seed={seed} step={executed} invariant failure: {checks}")
    rebuilt = ic_r0.replay_trace(institution.events, seed)
    if rebuilt.state_hash() != institution.state_hash():
        raise AssertionError(f"seed={seed} replay mismatch")
    plan = ic_r0.compile_institution(ic_r0.export_ir(institution))
    plan_errors = [error.message for error in Draft202012Validator(PLAN_SCHEMA).iter_errors(plan)]
    if plan_errors:
        raise AssertionError(f"seed={seed} compiler plan schema: {plan_errors}")
    if plan["production_usable"] is not False:
        raise AssertionError(f"seed={seed} compiler production_usable is not false")
    if plan["status"] != "SIMULATION_PLAN_ONLY":
        raise AssertionError(f"seed={seed} valid state was not compilable: {plan['requires_human_decision']}")
    return {
        "seed": seed,
        "executed": executed,
        "rejections": rejections,
        "lifecycle": institution.lifecycle,
        "state_hash": institution.state_hash(),
        "replay_ok": True,
        "compiler_status": plan["status"],
        "compiler_plan_valid": True,
    }


def main() -> int:
    runs = [run_seed(seed) for seed in SEEDS]
    document = {
        "format": "ic-r0-fuzz/0",
        "status": "OK",
        "seeds": SEEDS,
        "steps_per_seed": STEPS,
        "runs": runs,
        "scope": "SIMULATION_ONLY; random research policy, not a real agent",
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 fuzz OK: {len(runs)} seeds x {STEPS} steps, invariants and replay hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
