# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Pipeline P1 to P9 for KW-001, KW-002, KW-005 and the binding; carriers and sidecar."""

from __future__ import annotations

import hashlib
from typing import Any

import encoding
import errors
import schema
from crypto import SIZES, Policy, ed25519_encoding_ok, ed25519_verify, sha256
from errors import KwError
from identity import Registry, check_header

ARTIFACT_LIMIT, CARRIER_LIMIT, SIDECAR_LIMIT = 262144, 1048576, 8 * 1024 * 1024
PROTOCOLS = {
    "capability": "kw-capability",
    "receipt": "kw-execution-receipt",
    "ledger-checkpoint": "kw-ledger-checkpoint",
    "interop-key-binding": "kw-interop-key-binding",
}
PURPOSE = {
    "capability": "capability-issue",
    "receipt": "receipt-execute",
    "ledger-checkpoint": "ledger-checkpoint",
    "interop-key-binding": "interop-key-binding",
}


def _without(document: dict[str, Any], *names: str) -> dict[str, Any]:
    return {name: value for name, value in document.items() if name not in names}


def signer_message(document: dict[str, Any]) -> bytes:
    """What ``signature`` signs, for all four kinds: everything but its own value."""
    return encoding.canonicalize({**document, "signature": _without(document["signature"], "value")})


def _receipt_without_values(receipt: dict[str, Any], *signature_members: str) -> dict[str, Any]:
    return {
        **receipt,
        "witnesses": [_without(entry, "value") for entry in receipt["witnesses"]],
        "signature": _without(receipt["signature"], "value", *signature_members),
    }


def receipt_draft(receipt: dict[str, Any]) -> bytes:
    """The draft, which is also the message of every witness."""
    return encoding.canonicalize(_receipt_without_values(receipt, "signed_at"))


def receipt_draft_digest(receipt: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(receipt_draft(receipt)).hexdigest()


def content_digest(kind: str, document: dict[str, Any]) -> str:
    if kind == "capability":
        return "sha256:" + sha256(b"koinoweave/2/capability\n", signer_message(document))
    if kind == "receipt":
        covered = encoding.canonicalize(_receipt_without_values(document))
        return "sha256:" + sha256(b"koinoweave/2/receipt\n", covered)
    raise ValueError(kind)


def binding_proof_message(binding: dict[str, Any]) -> bytes:
    return b"koinoweave/2/interop-key-binding\n" + encoding.canonicalize(
        _without(binding, "wr_proof", "signature")
    )


def wr_key_id(public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public).hexdigest()[:32]


def _timestamps(kind: str, document: dict[str, Any]) -> list[str]:
    if kind == "capability":
        return [document["constraints"]["not_before"], document["constraints"]["expires_at"]]
    if kind == "receipt":
        return [document["execution"]["executed_at"], document["signature"]["signed_at"]]
    return [document["created_at" if kind == "ledger-checkpoint" else "issued_at"]]


def _check_signature(
    block: dict[str, Any], purpose: str, message: bytes, registry: Registry, policy: Policy, usage: str
) -> None:
    """P9 a to e for one signature block."""
    keys = registry.keys(block["identity_id"], block["key_epoch"])
    if not keys:
        raise KwError(errors.KEY_UNKNOWN, "identity or epoch not in the registry")
    matching = [k for k in keys if k.key.key_id == block["key_id"] and k.key.suite == block["suite"]]
    if not matching:
        raise KwError(errors.KEY_MISMATCH, "key_id or suite")
    if not any(purpose in entry.purposes for entry in matching):
        raise KwError(errors.PURPOSE, purpose)
    if not policy.permits(block["suite"], purpose, usage):
        raise KwError(errors.POLICY, block["suite"])
    matching[0].key.verify(purpose, message, encoding.b64decode(block["value"]))


def validate_document(
    kind: str, document: dict[str, Any], registry: Registry, policy: Policy, usage: str = "New"
) -> None:
    """P2 to P9 for an object that came out of strict JSON."""
    check_header(document, PROTOCOLS[kind])
    schema.check_schema(kind, document)
    schema.check_timestamps(*_timestamps(kind, document))
    signature = document["signature"]
    witnesses = document["witnesses"] if kind == "receipt" else []
    for block in [signature, *witnesses]:
        if block["suite"] not in SIZES:
            raise KwError(errors.SUITE_UNKNOWN, block["suite"])
    if kind == "receipt":
        names = [signature["identity_id"], *(entry["identity_id"] for entry in witnesses)]
        if len(set(names)) != len(names):
            raise KwError(errors.WITNESS_SET, "witness repeated or equal to the executor")
    else:
        named = document["authority"]["issuer_id"] if kind == "capability" else document["identity_id"]
        if named != signature["identity_id"]:
            raise KwError(errors.IDENTITY_MISMATCH, "named identity is not the signer")
    message = signer_message(document)
    draft = receipt_draft(document) if kind == "receipt" else b""
    _check_signature(signature, PURPOSE[kind], message, registry, policy, usage)
    for entry in witnesses:
        _check_signature(entry, "receipt-witness", draft, registry, policy, usage)
    if kind == "interop-key-binding":
        public = encoding.b64decode(document["wr_public_key"])
        if not ed25519_encoding_ok(public):
            raise KwError(errors.PUBLIC_KEY, "wr_public_key")
        if document["wr_key_id"] != wr_key_id(public):
            raise KwError(errors.KEY_MISMATCH, "wr_key_id")
        proof = encoding.b64decode(document["wr_proof"])
        if not ed25519_verify(public, binding_proof_message(document), proof):
            raise KwError(errors.SIGNATURE, "wr_proof")


def validate_artifact(
    kind: str, raw: bytes, registry: Registry, policy: Policy, usage: str = "New"
) -> dict[str, Any]:
    document = encoding.parse_strict(raw, ARTIFACT_LIMIT)
    validate_document(kind, document, registry, policy, usage)
    return document


def open_carrier(kind: str, raw: bytes) -> dict[str, Any]:
    """``receipt-bundle`` or ``identity-records``: the carrier only, not its items."""
    document = encoding.parse_strict(raw, CARRIER_LIMIT)
    schema.check_schema(kind, document, errors.CARRIER)
    return document


def import_bundle(raw: bytes, registry: Registry, policy: Policy) -> list[tuple[str, int, str]]:
    """Import order of receipt-bundle-0.2.md with strict receipts; returns (member, index, code).

    Record issues are reported under the index of the first record of their identity.
    """
    bundle = open_carrier("receipt-bundle", raw)
    issues: list[tuple[str, int, str]] = []
    groups: dict[str, list[tuple[int, Any]]] = {}
    for index, record in enumerate(bundle["identity_records"]):
        name = record.get("identity_id")
        groups.setdefault(name if isinstance(name, str) else "", []).append((index, record))
    for name, items in groups.items():
        if name not in registry.identities:
            issues.append(("identity_records", items[0][0], errors.KEY_UNKNOWN))
            continue
        for issue in registry.import_records(name, [record for _, record in items], policy):
            issues.append(("identity_records", items[0][0], str(issue["code"])))
    checks: tuple[tuple[str, str], ...] = (("capabilities", "capability"), ("receipts", "receipt"))
    for member, kind in checks:
        for index, document in enumerate(bundle[member]):
            try:
                if len(encoding.canonicalize(document)) > ARTIFACT_LIMIT:
                    raise KwError(errors.STRUCTURE, "size")
                validate_document(kind, document, registry, policy)
            except KwError as exc:
                issues.append((member, index, exc.code))
    return issues


def check_sidecar(raw: bytes) -> int:
    """Verify the bindings of a sidecar with the records it carries; returns their number.

    The records are read into a throw-away registry: a sidecar pins nothing.
    """
    items = encoding.parse_strict(raw, SIDECAR_LIMIT, top=list)
    bindings: list[dict[str, Any]] = []
    records: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        protocol = item.get("protocol") if isinstance(item, dict) else None
        if not isinstance(protocol, str):
            raise KwError(errors.STRUCTURE, "sidecar element")
        if protocol == PROTOCOLS["interop-key-binding"]:
            bindings.append(item)
        elif protocol == "kw-identity-record":
            if not isinstance(item.get("identity_id"), str):
                raise KwError(errors.STRUCTURE, "identity_id")
            records.setdefault(item["identity_id"], []).append(item)
        else:
            raise KwError(errors.PROTOCOL, protocol)
    registry, policy = Registry(), Policy()
    for name, group in records.items():
        for issue in registry.import_records(name, group, policy):
            raise KwError(str(issue["code"]), "sidecar record")
    for binding in bindings:
        if len(encoding.canonicalize(binding)) > ARTIFACT_LIMIT:
            raise KwError(errors.STRUCTURE, "size")
        validate_document("interop-key-binding", binding, registry, policy)
    return len(bindings)


