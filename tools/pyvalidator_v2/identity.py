# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""KW-004: record checks, import, state function and key states (kw-004-identity-0.2.md)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

import encoding
import errors
import schema
from crypto import COMPOSITES, SLH, PublicKey, Policy, sha256
from errors import KwError

RECORD_LIMIT = 65536
CONTROL, POSSESSION, RECOVERY = "identity-control", "identity-proof-of-possession", "identity-recovery"
MAX_ROTATE, MAX_RECOVER, EPOCH_STEP = 31, 7, 65536


@dataclass
class Record:
    """A record that passed its document checks (steps P1 to P8)."""

    raw: dict[str, Any]
    message: bytes
    digest: str
    key: PublicKey | None
    recovery_key: PublicKey | None

    identity_id = property(lambda self: self.raw["identity_id"])
    seq = property(lambda self: self.raw["seq"])
    type = property(lambda self: self.raw["type"])
    parent = property(lambda self: self.raw["previous_digest"])
    body = property(lambda self: self.raw["body"])

    @property
    def recovery_signed(self) -> bool:
        return self.type == "recover" or (self.type == "revoke" and self.body["authority"] == "recovery")

    @property
    def new_keys(self) -> list[PublicKey]:
        return [key for key in (self.key, self.recovery_key) if key is not None]


def required_purposes(record: dict[str, Any]) -> list[str]:
    body = record["body"]
    if record["type"] == "genesis":
        return [POSSESSION, RECOVERY]
    if record["type"] == "rotate":
        return [CONTROL, POSSESSION]
    if record["type"] == "recover":
        return [RECOVERY, POSSESSION] + ([RECOVERY] if body["recovery_key"] is not None else [])
    return [CONTROL if body["authority"] == "operational" else RECOVERY]


def record_message(record: dict[str, Any]) -> bytes:
    return encoding.canonicalize({name: value for name, value in record.items() if name != "signatures"})


def record_digest(record: dict[str, Any]) -> str:
    return "sha256:" + sha256(b"koinoweave/2/identity-record\n", record_message(record))


def identity_id(genesis: dict[str, Any]) -> str:
    subject = {name: value for name, value in genesis.items() if name not in ("identity_id", "signatures")}
    return "kwi2-" + sha256(b"koinoweave/2/identity-id\n", encoding.canonicalize(subject))


def check_header(document: dict[str, Any], protocol: str) -> None:
    """P2 and P3."""
    if not isinstance(document.get("protocol"), str):
        raise KwError(errors.STRUCTURE, "protocol")
    if document["protocol"] != protocol:
        raise KwError(errors.PROTOCOL, document["protocol"])
    if not isinstance(document.get("version"), str):
        raise KwError(errors.STRUCTURE, "version")
    if document["version"] != "0.2.0":
        raise KwError(errors.VERSION, document["version"])


def check_record_document(raw: Any) -> Record:
    """P1 to P8 with I1 and I2, for one record that came out of a strictly parsed file."""
    if not isinstance(raw, dict) or len(encoding.canonicalize(raw)) > RECORD_LIMIT:
        raise KwError(errors.STRUCTURE, "record size")
    check_header(raw, "kw-identity-record")
    schema.check_schema("identity-record", raw)
    body = raw["body"]
    schema.check_timestamps(raw["issued_at"], *([body["accept_until"]] if raw["type"] == "rotate" else []))
    for name in ("purposes", "compromised_epochs"):
        values = body.get(name, [])
        if any(a >= b for a, b in zip(values, values[1:])):
            raise KwError(errors.STRUCTURE, name + " not strictly ascending")
    # P5 looks at every suite before the bytes of any key.
    objects = [(name, body[name]) for name in ("key", "recovery_key") if body.get(name) is not None]
    for suite in [entry["suite"] for _, entry in objects] + [s["suite"] for s in raw["signatures"]]:
        if suite not in COMPOSITES and suite != SLH:
            raise KwError(errors.SUITE_UNKNOWN, suite)
    keys = {n: PublicKey.build(e["suite"], encoding.b64decode(e["public_key"])) for n, e in objects}  # I1
    if "key" in keys and keys["key"].suite == SLH:
        raise KwError(errors.RECORD, "key has the recovery suite")
    if "recovery_key" in keys and keys["recovery_key"].suite != SLH:
        raise KwError(errors.RECORD, "recovery_key has an operational suite")
    if [s["purpose"] for s in raw["signatures"]] != required_purposes(raw):
        raise KwError(errors.RECORD, "signature list")
    message = record_message(raw)
    digest = "sha256:" + sha256(b"koinoweave/2/identity-record\n", message)
    return Record(raw, message, digest, keys.get("key"), keys.get("recovery_key"))


@dataclass
class KeyEntry:
    """One key a valid record introduced."""

    epoch: int
    key: PublicKey
    purposes: tuple[str, ...]
    record: str


class Identity:
    """The set V of valid records of one identity."""

    def __init__(self, identity: str) -> None:
        self.identity_id = identity
        self.records: dict[str, Record] = {}

    # -- ancestry --

    def line(self, digest: str | None, extra: dict[str, Record] | None = None) -> list[Record]:
        """The record and its ancestors, nearest first."""
        result = []
        while digest is not None:
            record = self.records.get(digest) or (extra or {})[digest]
            result.append(record)
            digest = record.parent
        return result

    def is_ancestor(self, older: str, newer: str) -> bool:
        return older != newer and any(record.digest == older for record in self.line(newer))

    def related(self, a: str, b: str) -> bool:
        return a == b or self.is_ancestor(a, b) or self.is_ancestor(b, a)

    @staticmethod
    def in_force(line: list[Record]) -> Record:
        """The record that introduced the operational key in force at ``line[0]``."""
        return next(record for record in line if record.key is not None)

    @staticmethod
    def recovery_in_force(line: list[Record]) -> PublicKey:
        return next(record.recovery_key for record in line if record.recovery_key is not None)

    def check_ancestry(self, record: Record, candidates: dict[str, Record]) -> list[PublicKey]:
        """Section 2; returns the keys that must have signed, in order."""

        def need(condition: bool, detail: str) -> None:
            if not condition:
                raise KwError(errors.RECORD, detail)

        need(record.identity_id == self.identity_id, "record of another identity")
        body = record.body
        if record.type == "genesis":
            need(identity_id(record.raw) == record.identity_id, "identity_id is not that of this genesis")
            assert record.key is not None and record.recovery_key is not None
            return [record.key, record.recovery_key]
        need(record.parent in self.records or record.parent in candidates, "parent missing or invalid")
        line = self.line(record.parent, candidates)
        parent = line[0]
        need(parent.type != "revoke", "parent is a revoke")
        need(record.seq == parent.seq + 1, "seq")
        holder = self.in_force(line)
        assert holder.key is not None
        recovers = sum(1 for item in line if item.type == "recover")
        if record.type == "rotate":
            need(body["epoch"] == holder.body["epoch"] + 1, "epoch")
            rotates = 0
            for item in line:
                if item.type != "rotate":
                    break
                rotates += 1
            need(rotates < MAX_ROTATE, "too many rotate records in a row")
        elif record.type == "recover":
            need(body["epoch"] == EPOCH_STEP * (1 + recovers), "epoch")
            need(recovers < MAX_RECOVER, "too many recover records")
            epochs = {item.body["epoch"] for item in line if item.key is not None}
            need(set(body["compromised_epochs"]) <= epochs, "compromised_epochs is no ancestor epoch")
            if body["reason"] == "algorithm-failure":
                need(record.key.suite != holder.key.suite, "algorithm-failure keeps the failed suite")
        # Rule 5: no key and no component may come back.
        used = [key for item in line for key in item.new_keys]
        for key in record.new_keys:
            for other in used:
                need(key.key_id != other.key_id, "key reused")
                need(not set(key.component_digests) & set(other.component_digests), "key component reused")
            used.append(key)
        if record.type == "rotate":
            return [holder.key, record.key]
        if record.type == "recover":
            return [self.recovery_in_force(line), record.key] + (
                [record.recovery_key] if record.recovery_key is not None else []
            )
        return [holder.key if body["authority"] == "operational" else self.recovery_in_force(line)]

    # -- section 3 --

    def state(self) -> tuple[str, str | None]:
        """(state, head digest or None)."""
        records = self.records
        if not records:
            return "NONE", None
        if any(r.type == "revoke" and r.body["authority"] == "recovery" for r in records.values()):
            return "REVOKED", None
        recovers = [digest for digest, r in records.items() if r.type == "recover"]
        if any(not self.related(a, b) for a in recovers for b in recovers):
            return "CONFLICT", None
        if recovers:
            base = max(recovers, key=lambda digest: records[digest].seq)
        else:
            base = next(digest for digest, r in records.items() if r.type == "genesis")
        after = [base] + [digest for digest in records if self.is_ancestor(base, digest)]
        if any(not self.related(a, b) for a in after for b in after):
            return "CONFLICT", None
        head = max(after, key=lambda digest: records[digest].seq)
        return ("STOPPED" if records[head].type == "revoke" else "ACTIVE"), head

    def key_entries(self) -> list[KeyEntry]:
        return [
            KeyEntry(r.body["epoch"], r.key, tuple(r.body["purposes"]), r.digest)
            for r in self.records.values()
            if r.key is not None
        ]

    def _compromised_by(self, entry: KeyEntry, recover: Record) -> bool:
        line = self.line(recover.parent)
        holder = self.in_force(line)
        ancestor = any(r.digest == entry.record for r in line)
        if entry.record == holder.digest or not self.related(entry.record, recover.digest):
            return True
        if not ancestor:
            return False
        return entry.epoch in recover.body["compromised_epochs"] or (
            recover.body["reason"] == "algorithm-failure" and entry.key.suite == holder.key.suite
        )

    def key_states(self) -> list[dict[str, Any]]:
        """State of every (epoch, key_id), sorted. ``none``: not compromised, but the identity is not ACTIVE."""
        state, head = self.state()
        line = self.line(head)
        current = self.in_force(line).digest if state == "ACTIVE" else None
        result: dict[tuple[int, str], dict[str, Any]] = {}
        # By key_id in the whole identity: a compromised key is so at every epoch and branch.
        recovers = [r for r in self.records.values() if r.type == "recover"]
        compromised = {
            entry.key.key_id for entry in self.key_entries() if any(self._compromised_by(entry, r) for r in recovers)
        }
        for entry in self.key_entries():
            verdict, until = "none", None
            if entry.key.key_id in compromised:
                verdict = "compromised"
            elif entry.record == current:
                verdict = "active"
            elif state == "ACTIVE" and any(r.digest == entry.record for r in line):
                verdict = "retired"
                until = next(r.body["accept_until"] for r in line
                             if r.type == "rotate" and self.in_force(self.line(r.parent)).digest == entry.record)
            row = {"epoch": entry.epoch, "key_id": entry.key.key_id, "state": verdict, "accept_until": until}
            slot = (entry.epoch, entry.key.key_id)
            # The same key on two branches: compromised wins, then the branch that has a state.
            rank = ("none", "retired", "active", "compromised")
            if slot not in result or rank.index(verdict) > rank.index(result[slot]["state"]):
                result[slot] = row
        return [result[slot] for slot in sorted(result)]


def _verify_signatures(record: Record, expected: list[PublicKey]) -> None:
    """I4."""
    for entry, key in zip(record.raw["signatures"], expected, strict=True):
        if entry["key_id"] != key.key_id or entry["suite"] != key.suite:
            raise KwError(errors.KEY_MISMATCH, entry["purpose"])
        key.verify(entry["purpose"], record.message, encoding.b64decode(entry["value"]))


@dataclass
class Registry:
    """The pinned identities of one device."""

    identities: dict[str, Identity] = field(default_factory=dict)

    def keys(self, identity: str, epoch: int) -> list[KeyEntry]:
        known = self.identities.get(identity)
        return [] if known is None else [entry for entry in known.key_entries() if entry.epoch == epoch]

    def _foreign(self, identity: str) -> set[str]:
        return {
            name
            for other in self.identities.values()
            if other.identity_id != identity
            for record in other.records.values()
            for key in record.new_keys
            for name in (key.key_id, *key.component_digests)
        }

    def import_records(
        self, identity: str, raws: Iterable[Any], policy: Policy, check_policy: bool = True
    ) -> list[dict[str, str | None]]:
        """Section 4 for one pinned identity; returns the issues, sorted.

        ``check_policy=False`` is the recovery file's reading of a chain (section 6).
        """
        store = self.identities.setdefault(identity, Identity(identity))
        issues: list[tuple[str | None, str]] = []
        supplied: dict[str, list[Record]] = {}
        for raw in raws:  # step 1
            try:
                record = check_record_document(raw)
            except KwError as exc:
                issues.append((None, exc.code))
                continue
            if record.digest not in store.records:  # step 2
                supplied.setdefault(record.digest, []).append(record)

        foreign = self._foreign(identity)
        passed: dict[str, Record] = {}  # step 3
        for digest, copies in sorted(supplied.items(), key=lambda item: item[1][0].seq):
            try:
                expected = store.check_ancestry(copies[0], passed)
                if any(n in foreign for k in copies[0].new_keys for n in (k.key_id, *k.component_digests)):
                    raise KwError(errors.RECORD, "key belongs to another pinned identity")
            except KwError as exc:
                issues.append((digest, exc.code))
                continue
            failure: KwError | None = None
            for copy in copies:
                try:
                    _verify_signatures(copy, expected)
                    passed[digest] = copy
                    break
                except KwError as exc:
                    failure = failure or exc
            if digest not in passed and failure is not None:
                issues.append((digest, failure.code))

        def permitted(record: Record) -> bool:
            return not check_policy or all(
                policy.permits(entry["suite"], entry["purpose"], "New") for entry in record.raw["signatures"]
            )

        vouched = {  # step 4
            older.digest
            for record in passed.values()
            if record.recovery_signed and permitted(record)
            for older in store.line(record.parent, passed)
        }
        for digest, record in sorted(passed.items(), key=lambda item: item[1].seq):  # step 5
            if digest not in vouched and not permitted(record):
                issues.append((digest, errors.POLICY))
            elif record.parent is not None and record.parent not in store.records:
                issues.append((digest, errors.RECORD))
            else:
                store.records[digest] = record
        if not store.records:
            del self.identities[identity]
        issues.sort(key=lambda item: (item[0] or "", item[1]))
        return [{"record_digest": digest, "code": code} for digest, code in issues]
