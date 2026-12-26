# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Building blocks of the 0.2 corpus: labelled test keys, record and artifact builders."""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Callable

from Crypto.PublicKey import SLHDSA

import artifacts
import crypto
import identity as kw004
from crypto import ED25519, P384, SLH, SecretKey
from encoding import b64encode

WARNING = "TEST ONLY - published fixture secrets, never use them for anything else"
_DOMAIN = b"koinoweave/2/fixtures TEST ONLY\n"
ALL_PURPOSES = ["capability-issue", "identity-control", "interop-key-binding",
                "ledger-checkpoint", "receipt-execute", "receipt-witness"]
Edit = Callable[[dict[str, Any]], Any]


def stream(label: str, size: int) -> bytes:
    """Public, repeatable bytes for a label."""
    return hashlib.shake_256(_DOMAIN + label.encode("utf-8")).digest(size)


def digest(label: str) -> str:
    return "sha256:" + stream(label, 32).hex()


def uuid4(label: str) -> str:
    return str(uuid.UUID(bytes=stream(label, 16), version=4))


class KeyRing:
    """Labelled test keys; the only source of secrets in the corpus."""

    def __init__(self, cache: Path | None = None) -> None:
        self.keys: dict[str, SecretKey] = {}
        self.cache = cache

    def composite(self, label: str, suite: str) -> SecretKey:
        if label in self.keys:
            assert self.keys[label].suite == suite, label
            return self.keys[label]
        seed, rest = stream(label + "/ml-dsa", 32), stream(label + "/traditional", 64)
        if suite == P384:
            secret = SecretKey.encode_p384(seed, int.from_bytes(rest, "big") % (crypto.P384_ORDER - 1) + 1)
        else:
            secret = seed + rest[:32]
        return self.add(label, SecretKey(suite, secret))

    def recovery(self, label: str) -> SecretKey:
        if label not in self.keys:
            source = stream(label + "/slh-dsa", 72)
            taken = [source[:24], source[24:48], source[48:]]
            key = SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHA2_192s, randfunc=lambda n: taken.pop(0))
            self.add(label, SecretKey(SLH, key.sk))
        return self.keys[label]

    def add(self, label: str, key: SecretKey) -> SecretKey:
        self.keys[label] = key
        return key

    def sign(self, key: SecretKey, purpose: str, message: bytes) -> bytes:
        """SLH-DSA signatures are deterministic here and slow, so they may be cached."""
        if key.suite != SLH or self.cache is None:
            return key.sign(purpose, message)
        name = hashlib.sha256(key.public.data + purpose.encode() + b"\n" + message).hexdigest()
        path = self.cache / name
        if not path.exists():
            path.write_bytes(key.sign(purpose, message))
        return path.read_bytes()

    def document(self) -> dict[str, Any]:
        return {"format": "kw-test-keys/2", "warning": WARNING, "keys": [
            {"label": label, "suite": key.suite, "key_id": key.public.key_id,
             "public_key": b64encode(key.public.data), "secret_key": b64encode(key.data)}
            for label, key in sorted(self.keys.items())]}


def key_object(key: SecretKey) -> dict[str, str]:
    return {"suite": key.suite, "public_key": b64encode(key.public.data)}


class Rec:
    """A signed record with the secrets in force at it."""

    def __init__(self, raw: dict[str, Any], key: SecretKey, recovery: SecretKey, epoch: int) -> None:
        self.raw, self.key, self.recovery, self.epoch = raw, key, recovery, epoch

    @property
    def digest(self) -> str:
        return kw004.record_digest(self.raw)

    @property
    def identity_id(self) -> str:
        return self.raw["identity_id"]


class Records:
    """Builder for KW-004 records. ``edit`` changes the record before it is signed."""

    def __init__(self, ring: KeyRing) -> None:
        self.ring = ring

    def sign(self, raw: dict[str, Any], signers: list[tuple[Any, ...]]) -> dict[str, Any]:
        """``signers``: (purpose, key) or (purpose, key, purpose really used for signing)."""
        message = kw004.record_message(raw)
        raw["signatures"] = [
            {"purpose": s[0], "key_id": s[1].public.key_id, "suite": s[1].suite,
             "value": b64encode(self.ring.sign(s[1], s[-1] if len(s) == 3 else s[0], message))}
            for s in signers]
        return raw

    def _header(self, kind: str, parent: Rec | None, body: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocol": "kw-identity-record", "version": "0.2.0",
            "identity_id": parent.identity_id if parent else "",
            "seq": parent.raw["seq"] + 1 if parent else 0, "type": kind,
            "previous_digest": parent.digest if parent else None,
            "issued_at": "2026-11-07T00:00:00Z", "body": body,
        }

    def genesis(self, label: str, suite: str = ED25519, purposes: list[str] | None = None,
                edit: Edit | None = None, signers: list[tuple[Any, ...]] | None = None,
                key: SecretKey | None = None) -> Rec:
        key = key or self.ring.composite(label + "/key-0", suite)
        recovery = self.ring.recovery(label + "/recovery-0")
        raw = self._header("genesis", None, {
            "nonce": b64encode(stream(label + "/nonce", 32)), "epoch": 0, "key": key_object(key),
            "recovery_key": key_object(recovery), "purposes": purposes or ALL_PURPOSES})
        raw["identity_id"] = kw004.identity_id(raw)
        if edit:
            edit(raw)
        self.sign(raw, signers or [(kw004.POSSESSION, key), (kw004.RECOVERY, recovery)])
        return Rec(raw, key, recovery, 0)

    def rotate(self, parent: Rec, label: str, suite: str = ED25519, accept_until: str = "2026-12-01T00:00:00Z",
               edit: Edit | None = None, signers: list[tuple[Any, ...]] | None = None,
               key: SecretKey | None = None, purposes: list[str] | None = None) -> Rec:
        key = key or self.ring.composite(label, suite)
        raw = self._header("rotate", parent, {
            "epoch": parent.epoch + 1, "key": key_object(key), "purposes": purposes or ALL_PURPOSES,
            "accept_until": accept_until})
        if edit:
            edit(raw)
        self.sign(raw, signers or [(kw004.CONTROL, parent.key), (kw004.POSSESSION, key)])
        return Rec(raw, key, parent.recovery, raw["body"].get("epoch", 0))

    def recover(self, parent: Rec, label: str, generation: int = 1, suite: str = ED25519,
                reason: str = "key-compromise", compromised: list[int] | None = None,
                new_recovery: SecretKey | None = None, edit: Edit | None = None,
                signers: list[tuple[Any, ...]] | None = None, key: SecretKey | None = None) -> Rec:
        key = key or self.ring.composite(label, suite)
        raw = self._header("recover", parent, {
            "epoch": 65536 * generation, "key": key_object(key), "purposes": ALL_PURPOSES,
            "recovery_key": key_object(new_recovery) if new_recovery else None, "reason": reason,
            "compromised_epochs": compromised or []})
        if edit:
            edit(raw)
        default = [(kw004.RECOVERY, parent.recovery), (kw004.POSSESSION, key)]
        self.sign(raw, signers or default + ([(kw004.RECOVERY, new_recovery)] if new_recovery else []))
        return Rec(raw, key, new_recovery or parent.recovery, raw["body"].get("epoch", 0))

    def revoke(self, parent: Rec, authority: str = "operational", reason: str = "ceased",
               edit: Edit | None = None, signers: list[tuple[Any, ...]] | None = None) -> Rec:
        raw = self._header("revoke", parent, {"reason": reason, "authority": authority})
        if edit:
            edit(raw)
        signer = (kw004.CONTROL, parent.key) if authority == "operational" else (kw004.RECOVERY, parent.recovery)
        self.sign(raw, signers or [signer])
        return Rec(raw, parent.key, parent.recovery, parent.epoch)


def carrier(*records: Any, identity: str | None = None) -> dict[str, Any]:
    raws = [record.raw if isinstance(record, Rec) else record for record in records]
    return {"format": "kw-identity-records/1", "identity_id": identity or raws[0]["identity_id"], "records": raws}


def block(record: Rec, **members: Any) -> dict[str, Any]:
    return {"identity_id": record.identity_id, "key_epoch": record.epoch, "key_id": record.key.public.key_id,
            "suite": record.key.suite, **members}


def sign_document(kind: str, document: dict[str, Any], key: SecretKey, purpose: str | None = None) -> dict[str, Any]:
    message = artifacts.signer_message(document)
    document["signature"]["value"] = b64encode(key.sign(purpose or artifacts.PURPOSE[kind], message))
    return document


def capability(signer: Rec, label: str = "capability", edit: Edit | None = None, **constraints: Any) -> dict[str, Any]:
    document = {
        "protocol": "kw-capability", "version": "0.2.0", "envelope_id": uuid4(label),
        "source": {"system": "authorized-local-issuer", "contract_version": "local/1",
                   "record_digest": digest(label + "/source"), "assurance": "POST_QUANTUM"},
        "authority": {"issuer_id": signer.identity_id, "policy_digest": digest("policy"),
                      "authorization_digest": digest(label + "/authorization")},
        "capability": {"ticket_ref": "AW/2B/ticket-42", "action": "RELEASE_RESOURCE", "resource_class": "FOOD",
                       "unit": "RATION", "maximum_quantity": 10},
        "constraints": {"not_before": "2026-11-07T00:00:00Z", "expires_at": "2026-11-14T00:00:00Z",
                        "maximum_offline_uses": 2, **constraints},
        "signature": block(signer),
    }
    if edit:
        edit(document)
    return sign_document("capability", document, signer.key)


def receipt(executor: Rec, witnesses: list[Rec], label: str = "receipt", edit: Edit | None = None,
            edit_witnessed: Edit | None = None) -> dict[str, Any]:
    """``edit`` runs before the witnesses sign, ``edit_witnessed`` between them and the executor."""
    document = {
        "protocol": "kw-execution-receipt", "version": "0.2.0", "receipt_id": uuid4(label),
        "source_capability_digest": digest(label + "/capability"), "operation_id": uuid4(label + "/operation"),
        "resource": {"class": "FOOD", "quantity": 2, "unit": "RATION"},
        "execution": {"status": "LOCALLY_COMPLETED", "evidence_digest": digest(label + "/evidence"),
                      "evidence_kind": "DELIVERY_ATTESTATION", "time_confidence": "DEGRADED",
                      "executed_at": "2026-11-08T12:00:00Z"},
        "causality": {"parent_event_digests": []},
        "witnesses": [block(w) for w in witnesses],
        "signature": block(executor, signed_at="2026-11-08T12:03:10Z"),
    }
    if edit:
        edit(document)
    if isinstance(document.get("witnesses"), list):
        draft = artifacts.receipt_draft(document)
        for entry, witness in zip(document["witnesses"], witnesses):
            entry["value"] = b64encode(witness.key.sign("receipt-witness", draft))
    if edit_witnessed:
        edit_witnessed(document)
    return sign_document("receipt", document, executor.key)


def checkpoint(signer: Rec, label: str = "ledger", edit: Edit | None = None, **members: Any) -> dict[str, Any]:
    document = {
        "protocol": "kw-ledger-checkpoint", "version": "0.2.0", "identity_id": signer.identity_id,
        "first_event_hash": digest(label + "/first"), "seq": 41, "head_hash": digest(label + "/head"),
        "created_at": "2026-11-08T12:00:00Z", **members, "signature": block(signer),
    }
    if edit:
        edit(document)
    return sign_document("ledger-checkpoint", document, signer.key)


def wr_key(label: str) -> tuple[Any, bytes]:
    key = crypto.ed25519.Ed25519PrivateKey.from_private_bytes(stream(label + "/weave", 32))
    return key, key.public_key().public_bytes_raw()


def binding(signer: Rec, label: str = "weave-device", role: str = "device", edit: Edit | None = None,
            edit_proved: Edit | None = None) -> dict[str, Any]:
    """``edit`` runs before wr_proof is made, ``edit_proved`` between it and ``signature``."""
    secret, public = wr_key(label)
    document = {
        "protocol": "kw-interop-key-binding", "version": "0.2.0", "identity_id": signer.identity_id, "role": role,
        "wr_key_id": artifacts.wr_key_id(public), "wr_public_key": b64encode(public),
        "issued_at": "2026-11-07T00:00:00Z",
    }
    if edit:
        edit(document)
    document["wr_proof"] = b64encode(secret.sign(artifacts.binding_proof_message(document)))
    document["signature"] = block(signer)
    if edit_proved:
        edit_proved(document)
    return sign_document("interop-key-binding", document, signer.key)


def pretty(document: Any) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def clone(document: Any) -> Any:
    return copy.deepcopy(document)
