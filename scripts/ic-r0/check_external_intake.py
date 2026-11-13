#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test the external intake with a valid and a malformed temporary submission."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_external_contract  # noqa: E402

CHECKER = ROOT / "scripts/ic-r0/check_external_submissions.py"
EXAMPLE = ROOT / "docs/research/ic-r0/examples/external-compiler-submission.json"
OUT = ROOT / "docs/research/ic-r0/evidence/external-intake-selftest.json"


def run(directory: Path, output: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--directory", str(directory), "--output", str(output)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


def main() -> int:
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        valid = directory / "valid.json"
        shutil.copyfile(EXAMPLE, valid)
        adapter = directory / "adapter.json"
        adapter.write_text(json.dumps(check_external_contract.synthetic_results()))
        valid_out = directory / "valid-result.json"
        valid_run = run(directory, valid_out)
        valid_doc = json.loads(valid_out.read_text())
        valid_ok = (
            valid_run.returncode == 0
            and valid_doc["submission_count"] == 2
            and valid_doc["status"] == "OK"
            and all(item["accepted"] is True for item in valid_doc["submissions"])
            and valid_doc["external_validation"] is False
        )
        valid.unlink()
        adapter.unlink()
        broken = directory / "broken.json"
        broken.write_text(json.dumps({"format": "unknown", "implementation": "bad"}))
        broken_out = directory / "broken-result.json"
        broken_run = run(directory, broken_out)
        broken_doc = json.loads(broken_out.read_text())
        broken_ok = broken_run.returncode == 1 and broken_doc["status"] == "REJECTED"
    checks = {
        "valid_submission_accepted": valid_ok,
        "broken_submission_rejected": broken_ok,
        "still_not_external_validation": True,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-external-intake-selftest/0",
                "status": "OK" if all(checks.values()) else "FAILED",
                "checks": checks,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if not all(checks.values()):
        print(json.dumps(checks, indent=2), file=sys.stderr)
        return 1
    print("IC-R0 external intake self-test OK: valid accepted, broken rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
