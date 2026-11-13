#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate submissions placed in docs/research/ic-r0/external-submissions."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_compiler_contract  # noqa: E402
import check_external_contract  # noqa: E402

DIRECTORY = ROOT / "docs/research/ic-r0/external-submissions"
OUT = ROOT / "docs/research/ic-r0/evidence/external-submissions.json"


def validate(submission: dict) -> list[str]:
    if submission.get("format") == "ic-r0-compiler-submission/0":
        return check_compiler_contract.validate_submission(submission)
    if submission.get("format") == "ic-r0-external-submission/0":
        return check_external_contract.validate(submission)
    return ["unknown or missing submission format"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=DIRECTORY)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    directory = args.directory
    out = args.output
    files = sorted(path for path in directory.glob("*.json") if path.is_file())
    results = []
    errors = []
    for path in files:
        submission = json.loads(path.read_text())
        issues = validate(submission)
        errors.extend(f"{path.name}: {issue}" for issue in issues)
        results.append(
            {
                "file": path.name,
                "format": submission.get("format"),
                "implementation": submission.get("implementation"),
                "accepted": not issues,
                "errors": issues,
            }
        )
    document = {
        "format": "ic-r0-external-submissions/0",
        "status": "EXTERNAL_VALIDATION_PENDING" if not results else ("OK" if not errors else "REJECTED"),
        "submission_count": len(results),
        "submissions": results,
        "errors": errors,
        "external_validation": False,
        "note": "An accepted submission is not independent validation of real-world operation.",
    }
    out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 external submissions: {len(results)} valid; EXTERNAL_VALIDATION_PENDING={not results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
