#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate compiler-plan contract vectors and synthetic self-test."""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
from jsonschema import Draft202012Validator

import ic_r0  # noqa: E402

VECTORS = ROOT / "docs/research/ic-r0/compiler-plan-vectors.json"
IR_SCHEMAS = {
    "institution-ir/0": json.loads((ROOT / "docs/research/ic-r0/institution-ir.schema.json").read_text()),
    "institution-ir/1-draft": json.loads((ROOT / "docs/research/ic-r0/institution-ir-1-draft.schema.json").read_text()),
}
EXAMPLES = ROOT / "docs/research/ic-r0"
SELFTEST_OUT = ROOT / "docs/research/ic-r0/evidence/compiler-contract-self-test.json"
RESULT_OUT = ROOT / "docs/research/ic-r0/evidence/compiler-contract-result.json"


def build(vector: dict) -> dict:
    document = json.loads((EXAMPLES / vector["base"]).read_text())
    mutation = vector["mutation"]
    if mutation == "delete rules.exit_procedure":
        del document["rules"]["exit_procedure"]
    elif mutation == "add unsupported_invariants":
        document["unsupported_invariants"] = ["real_world_fairness"]
    elif mutation == "set conflict resolution OPEN_CONFLICT":
        document["conflicts"][0] = {"resource": "drill", "branches": ["a", "b"], "resolution": "OPEN_CONFLICT"}
    elif mutation == "set lifecycle dissolved":
        document["institution"]["lifecycle"] = "dissolved"
    elif mutation == "remove collective authority":
        grants = document.get("collective_grants", [])
        if grants:
            grant_id = grants[0]["id"]
            document["authorities"] = [item for item in document.get("authorities", []) if item["id"] != grant_id]
    else:
        assert mutation == "none"
    return document


def summary(plan: dict) -> dict:
    last = plan.get("plan", [{}])[-1] if plan.get("plan") else {}
    return {
        "status": plan["status"],
        "production_usable": plan["production_usable"],
        "last_human_decision": last.get("human_decision_required"),
    }


def validate_submission(submission: dict) -> list[str]:
    vectors = json.loads(VECTORS.read_text())["vectors"]
    expected = {vector["id"]: vector["expected"] for vector in vectors}
    errors = []
    if submission.get("format") != "ic-r0-compiler-submission/0":
        errors.append("unknown or missing submission format")
    if not submission.get("implementation"):
        errors.append("submission missing implementation")
    seen = set()
    for result in submission.get("results", []):
        vector_id = result.get("id")
        if vector_id not in expected:
            errors.append(f"unknown vector id: {vector_id}")
            continue
        if vector_id in seen:
            errors.append(f"duplicate vector id: {vector_id}")
            continue
        seen.add(vector_id)
        actual = {
            "status": result.get("status"),
            "production_usable": result.get("production_usable"),
            "last_human_decision": result.get("last_human_decision"),
        }
        if actual != expected[vector_id]:
            errors.append(f"{vector_id}: expected {expected[vector_id]}, got {actual}")
    errors.extend(f"missing vector: {vector_id}" for vector_id in expected if vector_id not in seen)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    vectors = json.loads(VECTORS.read_text())["vectors"]
    if args.input:
        submission = json.loads(args.input.read_text())
        errors = validate_submission(submission)
        RESULT_OUT.write_text(
            json.dumps(
                {
                    "format": "ic-r0-compiler-contract-result/0",
                    "implementation": submission.get("implementation"),
                    "status": "ACCEPTED" if not errors else "REJECTED",
                    "errors": errors,
                    "not_external_validation": True,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        print(f"IC-R0 compiler contract: {submission.get('implementation')} status={'ACCEPTED' if not errors else 'REJECTED'}")
        return 0 if not errors else 1
    if not args.self_test:
        parser.error("provide --self-test or --input SUBMISSION.json")
    results = []
    for vector in vectors:
        document = build(vector)
        schema_checked = vector.get("schema_check", True)
        if schema_checked:
            schema = IR_SCHEMAS.get(document.get("ir_version"))
            if schema is None:
                print(f"{vector['id']}: unsupported IR version", file=sys.stderr)
                return 1
            ir_errors = [error.message for error in Draft202012Validator(schema).iter_errors(document)]
            if ir_errors:
                print(f"{vector['id']}: IR schema errors: {ir_errors}", file=sys.stderr)
                return 1
        plan = ic_r0.compile_institution(document)
        actual = summary(plan)
        expected = vector["expected"]
        if actual != expected:
            print(f"{vector['id']}: expected {expected}, got {actual}", file=sys.stderr)
            return 1
        results.append({"id": vector["id"], "expected": expected, "actual": actual, "ir_schema_checked": schema_checked})
    synthetic = {
        "format": "ic-r0-compiler-submission/0",
        "implementation": "synthetic-reference",
        "results": [
            {"id": vector["id"], **vector["expected"]}
            for vector in vectors
        ],
        "not_external_validation": True,
    }
    assert not validate_submission(synthetic), "synthetic submission rejected"
    broken = copy.deepcopy(synthetic)
    broken["results"][0]["status"] = "WRONG"
    assert validate_submission(broken), "negative compiler submission accepted"
    SELFTEST_OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-compiler-contract-selftest/0",
                "status": "OK",
                "implementation": "synthetic-reference",
                "vectors": results,
                "ir_schema_validation": "checked per vector; missing-exit-rule intentionally invalid",
                "negative_fixture_rejected": True,
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 compiler contract OK: {len(results)} vectors")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
