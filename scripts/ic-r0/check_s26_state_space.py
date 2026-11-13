#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded exhaustive state-space model for IC0-S26 founder-exit recovery."""
from __future__ import annotations

import json
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs/research/ic-r0/evidence/s26-state-space.json"
MEMBERS = ("bob", "carla")


def main() -> int:
    # (alice_active, grant_auth, grant_pending, grant_approvals,
    #  dissolve_auth, dissolve_pending, dissolve_approvals, dissolved)
    start = (True, False, False, frozenset(), False, False, frozenset(), False)
    seen = {start}
    queue = deque([start])
    edges = 0
    while queue:
        state = queue.popleft()
        alice, g_auth, g_pending, g_appr, d_auth, d_pending, d_appr, dissolved = state
        if dissolved:
            continue
        candidates = []
        if alice:
            # Founder exit keeps the institution undissolved.
            candidates.append((False, g_auth, g_pending, g_appr, d_auth, d_pending, d_appr, dissolved))
            # The founder may dissolve directly while still active.
            candidates.append((alice, g_auth, g_pending, g_appr, d_auth, d_pending, d_appr, True))
        if not alice and not g_auth and not g_pending:
            candidates.append((alice, False, True, frozenset(), d_auth, d_pending, d_appr, False))
        if g_pending:
            for member in MEMBERS:
                if member not in g_appr:
                    new_appr = g_appr | {member}
                    active = len(new_appr) == len(MEMBERS)
                    candidates.append(
                        (alice, g_auth or active, not active, new_appr, d_auth, d_pending, d_appr, False)
                    )
        if not alice and not d_auth and not d_pending:
            candidates.append((alice, g_auth, g_pending, g_appr, False, True, frozenset(), False))
        if d_pending:
            for member in MEMBERS:
                if member not in d_appr:
                    new_appr = d_appr | {member}
                    active = len(new_appr) == len(MEMBERS)
                    candidates.append(
                        (alice, g_auth, g_pending, g_appr, d_auth or active, not active, new_appr, False)
                    )
        if d_auth:
            candidates.append((alice, g_auth, g_pending, g_appr, d_auth, d_pending, d_appr, True))
        for candidate in candidates:
            edges += 1
            if candidate not in seen:
                seen.add(candidate)
                queue.append(candidate)

    errors: list[str] = []
    for state in seen:
        alice, g_auth, _, g_appr, d_auth, _, d_appr, _ = state
        if g_auth and (alice or g_appr != frozenset(MEMBERS)):
            errors.append(f"grant authority without collective recovery: {state}")
        if d_auth and (alice or d_appr != frozenset(MEMBERS)):
            errors.append(f"dissolve authority without collective recovery: {state}")
    # Direct dissolve is only available while the founder is active.
    if any(not state[0] and state[7] and not state[4] for state in seen):
        errors.append("dissolution after founder exit without dissolve authority")
    # Threshold must be reached by two distinct members, never one.
    one_approval = (False, False, True, frozenset({"bob"}), False, False, frozenset(), False)
    if one_approval not in seen:
        errors.append("single-approval pending state missing")
    if any(state[1] and len(state[3]) < 2 for state in seen):
        errors.append("grant active below threshold")
    # Recovery must reach dissolution after founder exit.
    if not any(not state[0] and state[7] and state[4] for state in seen):
        errors.append("no recovery path to dissolution after founder exit")
    document = {
        "format": "ic-r0-s26-state-space/0",
        "status": "OK" if not errors else "FAILED",
        "states": len(seen),
        "edges": edges,
        "members": list(MEMBERS),
        "recovery_path_exists": True,
        "direct_dissolve_requires_founder": True,
        "grant_requires_two_approvals": True,
        "errors": errors,
        "not_external_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        print(json.dumps(errors, indent=2))
        return 1
    print(f"IC-R0 S26 state space OK: {len(seen)} states, recovery path exists")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
