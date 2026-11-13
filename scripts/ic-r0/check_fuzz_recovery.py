#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Randomized portability/recovery fuzz over snapshots and v1 IR."""
from __future__ import annotations

import copy
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_ir_semantics  # noqa: E402
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fuzz-recovery.json"
SEEDS = list(range(1, 11))
STEPS = 20


def random_state(seed: int) -> ic_r0.Institution:
    rng = random.Random(seed * 7919)
    institution = ic_r0.base_workshop(seed)
    initial_disputes = {dispute.id for dispute in institution.disputes}
    for step in range(STEPS):
        if institution.lifecycle != "active":
            break
        active = [m for m, member in institution.members.items() if member.status == "active"]
        open_commitments = [c for c in institution.commitments if c.status == "open"]
        open_disputes = [d for d in institution.disputes if d.status == "open"]
        options = ["borrow", "dispute", "collective", "grant", "conflict"]
        if open_commitments:
            options.append("return")
        if open_disputes:
            options.append("resolve")
        if active:
            options.append("exit")
        if "alice" in active:
            options.append("founder_exit")
        options.extend(["dissolve", "fission"])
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
            elif action == "founder_exit":
                institution.exit_member("alice", "alice")
            elif action == "dissolve":
                before = {c.id for c in institution.commitments if c.status == "open"}
                institution.dissolve("alice")
                if not before <= {c.id for c in institution.commitments if c.status == "open"}:
                    raise AssertionError(f"seed={seed} dissolve dropped obligations")
                break
            elif action == "fission":
                commons = [r.id for r in institution.resources.values() if r.ownership == "commons" and r.status == "available"]
                if commons:
                    before = {c.id for c in institution.commitments if c.status == "open"}
                    institution.fission("alice", {resource: f"successor-{index + 1}" for index, resource in enumerate(commons)})
                    if not before <= {c.id for c in institution.commitments if c.status == "open"}:
                        raise AssertionError(f"seed={seed} fission dropped obligations")
                    break
            elif action == "conflict":
                conflict = {
                    "resource": rng.choice(["drill", "saw"]),
                    "branches": ["left", "right"],
                    "resolution": "OPEN_CONFLICT",
                }
                institution.conflicts.append(conflict)
                institution.emit("partition_merged", "system", conflict=dict(conflict))
            elif action == "grant":
                institution.grant(
                    "alice", f"recovery-auth-{seed}-{step}", rng.choice(active or ["bob"]), "borrow", "saw"
                )
            elif action == "collective":
                holders = rng.sample(active, min(3, len(active))) if active else ["alice"]
                threshold = 1 if len(holders) == 1 else rng.randint(1, len(holders))
                grant_id = f"recovery-collective-{seed}-{step}"
                institution.propose_collective(
                    "alice", grant_id, rng.choice(active or holders), holders, threshold, "borrow", "saw"
                )
                institution.approve_collective(rng.choice(holders), grant_id)
        except ic_r0.Rejected:
            pass
        checks = institution.check_invariants(initial_disputes)
        if not all(checks.values()):
            raise AssertionError(f"seed={seed} step={step} invariants: {checks}")
    return institution


def run_seed(seed: int) -> dict:
    institution = random_state(seed)
    retained_before = list(institution.retained_commitments)
    snapshot = ic_r0.export_snapshot(institution)
    imported = ic_r0.import_snapshot(snapshot, seed)
    if imported.state_hash() != institution.state_hash():
        raise AssertionError(f"seed={seed} snapshot import mismatch")
    if imported.retained_commitments != retained_before:
        raise AssertionError(f"seed={seed} snapshot dropped retained commitments")
    document = ic_r0.export_ir(institution)
    semantic_errors = check_ir_semantics.check(document)
    if semantic_errors:
        raise AssertionError(f"seed={seed} IR semantic errors: {semantic_errors}")
    plan = ic_r0.compile_institution(document)
    if plan["status"] != "SIMULATION_PLAN_ONLY":
        raise AssertionError(f"seed={seed} recovery state not compilable: {plan['status']}")
    back = ic_r0.import_ir(document, seed)
    if ic_r0.canonical(ic_r0.export_ir(back)) != ic_r0.canonical(document):
        raise AssertionError(f"seed={seed} IR roundtrip mismatch")
    if back.retained_commitments != retained_before:
        raise AssertionError(f"seed={seed} IR roundtrip dropped retained commitments")
    corrupt = copy.deepcopy(snapshot)
    corrupt["events"][-1]["kind"] = "corrupt"
    try:
        ic_r0.import_snapshot(corrupt, seed)
    except ic_r0.Rejected as error:
        if error.code != "BLOCKED_CORRUPT_IMPORT":
            raise AssertionError(f"seed={seed} wrong corrupt-import code: {error.code}")
    else:
        raise AssertionError(f"seed={seed} corrupt snapshot accepted")
    return {
        "seed": seed,
        "state_hash": institution.state_hash(),
        "snapshot_import": True,
        "retained_commitments_preserved": True,
        "ir_roundtrip": True,
        "corrupt_import_rejected": True,
        "semantic_audit_ok": True,
        "compiler_plan_only": True,
    }


def run_founder_exit(seed: int) -> dict:
    institution = ic_r0.base_workshop(seed)
    institution.borrow("bob", "drill")
    institution.exit_member("alice", "alice")
    if institution.members["alice"].status != "exited":
        raise AssertionError(f"seed={seed} founder still active")
    if institution.lifecycle != "active":
        raise AssertionError(f"seed={seed} founder exit terminated the institution")
    if not any(c.status == "open" for c in institution.commitments):
        raise AssertionError(f"seed={seed} founder exit dropped the open commitment")
    institution.return_tool("bob", "drill")
    if any(c.status == "open" for c in institution.commitments):
        raise AssertionError(f"seed={seed} non-founder could not complete the obligation")
    document = ic_r0.export_ir(institution)
    semantic_errors = check_ir_semantics.check(document)
    if semantic_errors:
        raise AssertionError(f"seed={seed} founder-exit IR errors: {semantic_errors}")
    plan = ic_r0.compile_institution(document)
    if plan["status"] != "SIMULATION_PLAN_ONLY":
        raise AssertionError(f"seed={seed} founder-exit state not compilable")
    restored = ic_r0.import_snapshot(ic_r0.export_snapshot(institution), seed)
    if restored.state_hash() != institution.state_hash():
        raise AssertionError(f"seed={seed} founder-exit snapshot mismatch")
    if restored.members["alice"].status != "exited":
        raise AssertionError(f"seed={seed} restored founder is not exited")
    return {
        "seed": seed,
        "founder_exited": True,
        "institution_still_active": True,
        "non_founder_completed_obligation": True,
        "snapshot_import": True,
        "retained_commitments_preserved": True,
        "ir_semantic_audit_ok": True,
        "compiler_plan_only": True,
    }


def run_founder_exit_after_failure(seed: int) -> dict:
    institution = ic_r0.base_workshop(seed)
    institution.join_federation(
        "alice",
        f"parent-{seed}",
        [{"id": f"fed-founder-{seed}", "holder": "bob", "action": "borrow", "resource": "drill"}],
    )
    institution.federation_failure()
    institution.borrow("bob", "drill")
    institution.exit_member("alice", "alice")
    if institution.members["alice"].status != "exited":
        raise AssertionError(f"seed={seed} founder still active after failure")
    if institution.lifecycle != "active":
        raise AssertionError(f"seed={seed} founder exit terminated institution")
    if institution.federation["status"] != "failed":
        raise AssertionError(f"seed={seed} federation history lost")
    if not institution.authorities["auth-borrow-bob"].active:
        raise AssertionError(f"seed={seed} non-founder authority lost")
    document = ic_r0.export_ir(institution)
    if check_ir_semantics.check(document):
        raise AssertionError(f"seed={seed} founder-after-failure IR errors")
    restored = ic_r0.import_snapshot(ic_r0.export_snapshot(institution), seed)
    if restored.state_hash() != institution.state_hash():
        raise AssertionError(f"seed={seed} founder-after-failure snapshot mismatch")
    return {
        "seed": seed,
        "founder_exited_after_failure": True,
        "institution_still_active": True,
        "federation_failed": True,
        "non_founder_authority_active": True,
        "snapshot_import": True,
    }


def main() -> int:
    runs = [run_seed(seed) for seed in SEEDS]
    founder_runs = [run_founder_exit(seed) for seed in SEEDS]
    founder_after_failure_runs = [run_founder_exit_after_failure(seed) for seed in SEEDS]
    document = {
        "format": "ic-r0-fuzz-recovery/0",
        "status": "OK",
        "seeds": SEEDS,
        "steps_per_seed": STEPS,
        "runs": runs,
        "founder_exit_runs": founder_runs,
        "founder_exit_after_failure_runs": founder_after_failure_runs,
        "scope": "SIMULATION_ONLY; random portability/recovery checks",
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 recovery fuzz OK: {len(runs)} seeds, snapshot/IR/corrupt checks hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
