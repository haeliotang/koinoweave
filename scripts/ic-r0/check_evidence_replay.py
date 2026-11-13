#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Re-run every scenario and compare its state/trace hashes with the evidence."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
OUT = ROOT / "docs/research/ic-r0/evidence/evidence-replay.json"


def main() -> int:
    document = json.loads(EVIDENCE.read_text())
    seed = document["seed"]
    errors = []
    for scenario in document["scenarios"]:
        replayed = ic_r0.run_scenario(scenario["name"], seed)
        mismatches = []
        for key in ("state_hash", "trace_hash", "status"):
            if replayed[key] != scenario[key]:
                mismatches.append(key)
        if len(replayed["events"]) != len(scenario["events"]):
            mismatches.append("event_count")
        if mismatches:
            errors.append({"scenario": scenario["name"], "mismatches": mismatches})
    result = {
        "format": "ic-r0-evidence-replay/0",
        "status": "OK" if not errors else "FAILED",
        "seed": seed,
        "scenarios": len(document["scenarios"]),
        "errors": errors,
    }
    OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if errors:
        for item in errors[:10]:
            print(f"{item['scenario']}: {item['mismatches']}", file=sys.stderr)
        return 1
    print(f"IC-R0 evidence replay OK: {len(document['scenarios'])} scenarios match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
