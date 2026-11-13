#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extended randomized sweep with additional seeds."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import check_fuzz  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/fuzz-long.json"
SEEDS = list(range(21, 121))


def main() -> int:
    runs = [check_fuzz.run_seed(seed) for seed in SEEDS]
    statuses: dict[str, int] = {}
    for run in runs:
        statuses[run["compiler_status"]] = statuses.get(run["compiler_status"], 0) + 1
    document = {
        "format": "ic-r0-fuzz-long/0",
        "status": "OK",
        "seeds": SEEDS,
        "runs": len(runs),
        "compiler_status_counts": statuses,
        "scope": "SIMULATION_ONLY; extended randomized research policy",
        "not_real_world_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 long fuzz OK: {len(runs)} additional seeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
