# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Event hashing of ledger generation 2 and the checkpoint check (KW-005)."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

import artifacts
import errors
from crypto import Policy
from errors import KwError
from identity import Registry

ZERO = "sha256:" + "0" * 64


def _lp(text: str) -> bytes:
    data = text.encode("utf-8")
    return struct.pack("<Q", len(data)) + data


def chain_events(events: list[tuple[str, str, int]]) -> list[dict[str, Any]]:
    """Number and hash ``(kind, payload_json, created_at_unix)`` events from 1."""
    result, previous = [], ZERO
    for seq, (kind, payload, created) in enumerate(events, 1):
        tail = _lp(kind) + _lp(payload) + struct.pack("<q", created)
        event_id = "sha256:" + hashlib.sha256(b"kw-event-id-v2" + struct.pack("<Q", seq) + tail).hexdigest()
        digest = hashlib.sha256(
            b"kw-event-hash-v2" + struct.pack("<Q", seq) + _lp(event_id) + _lp(previous) + tail
        )
        previous_in, previous = previous, "sha256:" + digest.hexdigest()
        result.append({"seq": seq, "kind": kind, "payload_json": payload, "created_at_unix": created,
                       "prev_hash": previous_in, "event_id": event_id, "hash": previous})
    return result


def check_exported(raw: bytes, hashes: list[str], registry: Registry, policy: Policy) -> str:
    """``MATCH`` or ``OTHER_LEDGER``; everything else raises.

    A mismatch raises KW-4006. A signature that nobody can judge here raises its own code with a detail
    that starts with ``NOT_VERIFIABLE``. Any other failure of P1 to P8 raises its own code.
    """
    not_verifiable = {errors.KEY_UNKNOWN, errors.POLICY, errors.SUITE_UNKNOWN}
    before_p9 = {errors.STRUCTURE, errors.PROTOCOL, errors.VERSION, errors.CANONICAL,
                 errors.IDENTITY_MISMATCH}
    try:
        checkpoint = artifacts.validate_artifact("ledger-checkpoint", raw, registry, policy)
    except KwError as exc:
        if exc.code in before_p9:
            raise
        if exc.code in not_verifiable:
            raise KwError(exc.code, "NOT_VERIFIABLE") from exc
        raise KwError(errors.CHECKPOINT, "MISMATCH: " + exc.code) from exc
    if not hashes or checkpoint["first_event_hash"] != hashes[0]:
        return "OTHER_LEDGER"
    if checkpoint["seq"] > len(hashes) or hashes[checkpoint["seq"] - 1] != checkpoint["head_hash"]:
        raise KwError(errors.CHECKPOINT, "MISMATCH: event")
    return "MATCH"
