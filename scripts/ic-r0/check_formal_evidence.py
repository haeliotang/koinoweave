#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that formal model files, logs and recorded metadata agree."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "docs/research/ic-r0/models"
EVIDENCE = ROOT / "docs/research/ic-r0/evidence"
OUT = EVIDENCE / "formal-evidence.json"

CHECKS = [
    ("tlc-workshop.log", "workshop.tla", ["Model checking completed. No error", "10,192 states"]),
    ("tlc-counterexample.log", "workshop.tla", ["violated"]),
    ("tlc-collective.log", "collective.tla", ["Model checking completed. No error"]),
    ("tlc-collective-counterexample.log", "collective.tla", ["violated"]),
    ("tlc-conflict.log", "conflict.tla", ["Model checking completed. No error"]),
    ("tlc-conflict-counterexample.log", "conflict.tla", ["violated"]),
    ("tlc-federation.log", "federation.tla", ["no error"]),
    ("tlc-federation-counterexample.log", "federation.tla", ["violated"]),
    ("alloy-workshop.log", "workshop.als", ["UNSAT"]),
    ("alloy-counterexample.log", "workshop.als", ["SAT"]),
    ("alloy-collective.log", "collective.als", ["UNSAT"]),
    ("alloy-collective-counterexample.log", "collective.als", ["SAT"]),
    ("alloy-conflict.log", "conflict.als", ["UNSAT"]),
    ("alloy-conflict-counterexample.log", "conflict.als", ["SAT"]),
]


def main() -> int:
    errors: list[str] = []
    results = []
    for log_name, model_name, markers in CHECKS:
        log = EVIDENCE / log_name
        model = MODELS / model_name
        if not log.is_file():
            errors.append(f"missing log: {log_name}")
            continue
        if not model.is_file():
            errors.append(f"missing model: {model_name}")
            continue
        text = log.read_text()
        missing = [marker for marker in markers if marker not in text]
        if missing:
            errors.append(f"{log_name}: missing markers {missing}")
        results.append(
            {
                "log": log_name,
                "model": model_name,
                "markers_ok": not missing,
                "log_sha256": "sha256:" + hashlib.sha256(log.read_bytes()).hexdigest(),
                "model_sha256": "sha256:" + hashlib.sha256(model.read_bytes()).hexdigest(),
            }
        )
    metadata = json.loads((EVIDENCE / "ic-r0-evidence.json").read_text())["formal_models"]
    for key in ["tla_workshop", "tla_collective", "tla_federation", "alloy_workshop", "alloy_collective", "alloy_conflict"]:
        if not metadata.get(key):
            errors.append(f"formal_models missing {key}")
    document = {
        "format": "ic-r0-formal-evidence/0",
        "status": "OK" if not errors else "FAILED",
        "results": results,
        "metadata": {key: metadata.get(key) for key in sorted(metadata)},
        "errors": errors,
        "not_a_recheck": True,
        "note": "validates recorded model/log/metadata consistency; does not rerun TLC or Alloy",
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 formal evidence OK: {len(results)} model/log pairs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
