#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static isolation audit for the IC-R0 research track."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts/ic-r0"
OUT = ROOT / "docs/research/ic-r0/evidence/research-isolation.json"
FORBIDDEN = {
    "network-import": re.compile(r"^\s*(?:import|from)\s+(requests|urllib|http\.client|socket|paramiko|fabric)\b", re.M),
    "remote-command": re.compile(r"\b(git\s+push|curl\s|wget\s|ssh\s|scp\s|rsync\s)"),
    "protocol-baseline": re.compile(r"(crates/|protocols/|android/|j1/l9|J1a|K8)"),
}


def main() -> int:
    findings = []
    files = sorted(
        path for path in SCRIPTS.iterdir() if path.is_file() and path.suffix in {".py", ".js", ".sh"}
    )
    for path in files:
        if path.name == "check_research_isolation.py":
            continue
        text = path.read_text()
        for name, pattern in FORBIDDEN.items():
            if pattern.search(text):
                findings.append({"file": path.name, "rule": name})
    document = {
        "format": "ic-r0-research-isolation/0",
        "status": "OK" if not findings else "FAILED",
        "files_scanned": len(files),
        "rules": sorted(FORBIDDEN),
        "findings": findings,
        "scope": "static scan of scripts/ic-r0; not a security sandbox",
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if findings:
        print(json.dumps(findings, indent=2))
        return 1
    print(f"IC-R0 research isolation OK: {len(files)} scripts, no remote/baseline access")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
