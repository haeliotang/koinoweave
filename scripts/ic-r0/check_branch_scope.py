#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit that the research branch only changes isolated research paths."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs/research/ic-r0/evidence/branch-scope.json"
ALLOWED = (
    "docs/research/",
    "scripts/ic-r0/",
    "REUSE.toml",
    ".github/workflows/research-ic-r0.yml",
)


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def main() -> int:
    base = None
    for candidate in ("main", "origin/main"):
        resolved = git("rev-parse", "--verify", "--quiet", candidate)
        if resolved.returncode == 0:
            base = candidate
            merge_base = git("merge-base", candidate, "HEAD").stdout.strip()
            break
    else:
        merge_base = ""
    if not merge_base:
        OUT.write_text(
            json.dumps(
                {
                    "format": "ic-r0-branch-scope/0",
                    "status": "SKIPPED",
                    "reason": "no main or origin/main ref available",
                    "allowed_prefixes": list(ALLOWED),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        print("IC-R0 branch scope SKIPPED: no base ref")
        return 0
    diff = git("diff", "--name-only", f"{merge_base}...HEAD")
    if diff.returncode != 0:
        document = {
            "format": "ic-r0-branch-scope/0",
            "status": "FAILED",
            "base": base,
            "merge_base": merge_base,
            "outside_allowed": [],
            "error": diff.stderr.strip() or "git diff failed",
            "allowed_prefixes": list(ALLOWED),
        }
        OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        print(document["error"])
        return 1
    changed = [line for line in diff.stdout.splitlines() if line]
    outside = [path for path in changed if not path.startswith(ALLOWED)]
    document = {
        "format": "ic-r0-branch-scope/0",
        "status": "OK" if not outside else "FAILED",
        "base": base,
        "merge_base": merge_base,
        "outside_allowed": outside,
        "allowed_prefixes": list(ALLOWED),
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if outside:
        print("\n".join(outside))
        return 1
    print(f"IC-R0 branch scope OK: {len(changed)} changed files inside research paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
