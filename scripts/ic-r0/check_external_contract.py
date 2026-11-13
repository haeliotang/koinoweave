#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate a language-neutral external implementation submission against IC-R0 vectors."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "docs/research/ic-r0/domain-pack-vectors.json"
SELFTEST_OUT = ROOT / "docs/research/ic-r0/evidence/external-contract-self-test.json"
RESULT_OUT = ROOT / "docs/research/ic-r0/evidence/external-contract-result.json"


def normalise(value: dict) -> dict:
    return {
        "status": value.get("status"),
        "code": value.get("code"),
        "packs": value.get("packs"),
    }


def validate(submission: dict) -> list[str]:
    errors: list[str] = []
    if submission.get("format") != "ic-r0-external-submission/0":
        errors.append("unknown or missing submission format")
    if submission.get("scope") != "SIMULATION_ONLY":
        errors.append("submission scope must be SIMULATION_ONLY")
    if not submission.get("implementation"):
        errors.append("submission missing implementation name")
    vector_doc = json.loads(VECTORS.read_text())
    expected = {item["id"]: item["expected"] for item in vector_doc["vectors"]}
    results = submission.get("results")
    if not isinstance(results, list):
        return errors + ["results must be a list"]
    seen = set()
    for result in results:
        vector_id = result.get("id")
        if vector_id not in expected:
            errors.append(f"unknown vector id: {vector_id}")
            continue
        if vector_id in seen:
            errors.append(f"duplicate vector id: {vector_id}")
            continue
        seen.add(vector_id)
        actual = normalise(result)
        wanted = normalise(expected[vector_id])
        if actual != wanted:
            errors.append(f"{vector_id}: expected {wanted}, got {actual}")
        if "packs" not in result:
            errors.append(f"{vector_id}: packs field missing")
    for vector_id in expected:
        if vector_id not in seen:
            errors.append(f"missing vector: {vector_id}")
    return errors


def synthetic_results() -> dict:
    vector_doc = json.loads(VECTORS.read_text())
    return {
        "format": "ic-r0-external-submission/0",
        "implementation": "synthetic-reference",
        "scope": "SIMULATION_ONLY",
        "results": [
            {"id": item["id"], **normalise(item["expected"])}
            for item in vector_doc["vectors"]
        ],
        "not_external_validation": True,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        submission = synthetic_results()
        errors = validate(submission)
        assert not errors, errors
        bad_format = json.loads(json.dumps(submission))
        bad_format["format"] = "wrong"
        assert validate(bad_format), "bad submission format was accepted"
        broken = json.loads(json.dumps(submission))
        broken["results"][0]["status"] = "SIMULATED"
        broken["results"][0]["code"] = "WRONG"
        assert validate(broken), "negative external submission was accepted"
        SELFTEST_OUT.write_text(
            json.dumps(
                {
                    "format": "ic-r0-external-contract-selftest/0",
                    "status": "OK",
                    "implementation": "synthetic-reference",
                    "negative_fixture_rejected": True,
                    "vector_count": len(submission["results"]),
                    "not_external_validation": True,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        print(f"IC-R0 external contract self-test OK: {len(submission['results'])} vectors")
        return 0
    if not args.input:
        parser.error("provide --input SUBMISSION.json or --self-test")
    submission = json.loads(args.input.read_text())
    errors = validate(submission)
    document = {
        "format": "ic-r0-external-contract-result/0",
        "implementation": submission.get("implementation"),
        "status": "ACCEPTED" if not errors else "REJECTED",
        "errors": errors,
        "not_external_validation": True,
        "note": "acceptance here is contract conformance, not external validation of Koinoweave",
    }
    RESULT_OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 external contract: {submission.get('implementation')} status={document['status']} errors={len(errors)}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
