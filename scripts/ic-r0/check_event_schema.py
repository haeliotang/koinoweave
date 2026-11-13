#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check event-trace structure across all recorded scenarios."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/ic-r0/evidence/ic-r0-evidence.json"
TRACEABILITY = ROOT / "docs/research/ic-r0/evidence/traceability.json"
OUT = ROOT / "docs/research/ic-r0/evidence/event-schema.json"


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text())
    traceability = json.loads(TRACEABILITY.read_text())
    coverage = traceability["coverage"]
    known = set(coverage["mapped_event_kinds"]) | set(coverage["unmapped_event_kinds"]) | {"genesis"}
    errors: list[str] = []
    event_count = 0
    for scenario in evidence["scenarios"]:
        events = scenario["events"]
        expected = list(range(1, len(events) + 1))
        actual = [event.get("seq") for event in events]
        if actual != expected:
            errors.append(f"{scenario['name']}: seq is not 1..n")
        for event in events:
            event_count += 1
            if not isinstance(event.get("kind"), str) or not event.get("kind"):
                errors.append(f"{scenario['name']}: missing kind")
            elif event["kind"] not in known:
                errors.append(f"{scenario['name']}: unknown event kind {event['kind']}")
            if not isinstance(event.get("actor"), str) or not event.get("actor"):
                errors.append(f"{scenario['name']}: missing actor at seq {event.get('seq')}")
            try:
                json.dumps(event)
            except (TypeError, ValueError):
                errors.append(f"{scenario['name']}: event not JSON-serializable at seq {event.get('seq')}")
    document = {
        "format": "ic-r0-event-schema/0",
        "status": "OK" if not errors else "FAILED",
        "scenarios": len(evidence["scenarios"]),
        "events": event_count,
        "known_event_kinds": len(known),
        "errors": errors,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        for error in errors[:20]:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 event schema OK: {event_count} events across {len(evidence['scenarios'])} scenarios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
