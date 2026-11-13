#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate every compiler dry-run outcome against the compiler-plan schema."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

SCHEMA = json.loads((ROOT / "docs/research/ic-r0/compiler-plan.schema.json").read_text())
OUT = ROOT / "docs/research/ic-r0/evidence/compiler-plans.json"


def main() -> int:
    ir = json.loads((ROOT / "docs/research/ic-r0/examples/workshop.ir.json").read_text())
    missing = copy.deepcopy(ir)
    del missing["rules"]["exit_procedure"]
    unsupported = copy.deepcopy(ir)
    unsupported["unsupported_invariants"] = ["real_world_fairness"]
    v1 = json.loads((ROOT / "docs/research/ic-r0/examples/conflict.ir.json").read_text())
    open_doc = copy.deepcopy(v1)
    open_doc["conflicts"][0] = {"resource": "drill", "branches": ["a", "b"], "resolution": "OPEN_CONFLICT"}
    unknown_version = copy.deepcopy(ir)
    unknown_version["ir_version"] = "institution-ir/999"
    missing_section = copy.deepcopy(ir)
    del missing_section["rules"]
    migrated_v1 = json.loads((ROOT / "docs/research/ic-r0/examples/workshop.ir.v1.json").read_text())
    cases = {
        "complete": ir,
        "missing_exit": missing,
        "unsupported": unsupported,
        "open_conflict": open_doc,
        "decided_conflict": v1,
        "unknown_version": unknown_version,
        "missing_section": missing_section,
        "migrated_v1": migrated_v1,
    }
    expected_status = {
        "complete": "SIMULATION_PLAN_ONLY",
        "missing_exit": "REQUIRES_HUMAN_DECISION",
        "unsupported": "UNSUPPORTED_INVARIANT",
        "open_conflict": "SIMULATION_PLAN_ONLY",
        "decided_conflict": "SIMULATION_PLAN_ONLY",
        "unknown_version": "REQUIRES_HUMAN_DECISION",
        "missing_section": "REQUIRES_HUMAN_DECISION",
        "migrated_v1": "SIMULATION_PLAN_ONLY",
    }
    validator = Draft202012Validator(SCHEMA)
    results = []
    for name, document in cases.items():
        plan = ic_r0.compile_institution(document)
        errors = [error.message for error in validator.iter_errors(plan)]
        if errors:
            print(f"{name}: {errors}", file=sys.stderr)
            return 1
        steps = plan.get("plan", [])
        names = [step.get("step") for step in steps]
        if len(names) != len(set(names)):
            print(f"{name}: duplicate plan step names", file=sys.stderr)
            return 1
        if plan["status"] == "SIMULATION_PLAN_ONLY" and not steps:
            print(f"{name}: plan-only result has no steps", file=sys.stderr)
            return 1
        for step in plan.get("plan", []):
            if not step.get("authorization"):
                print(f"{name}: plan step missing authorization: {step.get('step')}", file=sys.stderr)
                return 1
            if not step.get("invariants"):
                print(f"{name}: plan step missing invariants: {step.get('step')}", file=sys.stderr)
                return 1
            if step.get("simulation_only") is not True:
                print(f"{name}: plan step is not simulation-only: {step.get('step')}", file=sys.stderr)
                return 1
        if plan["status"] != expected_status[name]:
            print(f"{name}: expected {expected_status[name]}, got {plan['status']}", file=sys.stderr)
            return 1
        results.append({"case": name, "status": plan["status"], "plan_steps": len(plan.get("plan", []))})
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-compiler-plan-check/0",
                "status": "OK",
                "cases": results,
                "production_usable_always_false": True,
                "not_real_world_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 compiler plan schema OK: {len(results)} outcomes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
