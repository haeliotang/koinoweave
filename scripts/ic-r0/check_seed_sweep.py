#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run every scenario across multiple seeds and check invariant/replay stability."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/seed-sweep.json"
SEEDS = list(range(1, 21)) + [20261114]


def main() -> int:
    lab_hashes = set()
    failures = []
    runs = 0
    for seed in SEEDS:
        for name in ic_r0.SCENARIOS:
            result = ic_r0.run_scenario(name, seed)
            runs += 1
            if not all(result["invariants"].values()):
                failures.append(f"seed={seed} scenario={name} invariants={result['invariants']}")
            if name == "lab_run":
                lab_hashes.add(result["trace_hash"])
        # same seed must reproduce the lab trace
        first = ic_r0.run_scenario("lab_run", seed)
        second = ic_r0.run_scenario("lab_run", seed)
        if first["trace_hash"] != second["trace_hash"]:
            failures.append(f"seed={seed} lab trace not deterministic")
    if len(lab_hashes) < 2:
        failures.append("lab trace does not vary across seeds")
    document = {
        "format": "ic-r0-seed-sweep/0",
        "status": "OK" if not failures else "FAILED",
        "seeds": SEEDS,
        "scenario_runs": runs,
        "unique_lab_traces": len(lab_hashes),
        "failures": failures,
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print(
        f"IC-R0 seed sweep OK: {len(SEEDS)} seeds, {runs} scenario runs, "
        f"{len(lab_hashes)} unique lab traces"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
