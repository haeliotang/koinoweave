# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Recovery file ``kw-recovery-key/1`` (kw-004-identity-0.2.md, section 6)."""

from __future__ import annotations

from typing import Any

from Crypto.Cipher import ChaCha20_Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import encoding
import errors
import schema
from crypto import SLH, Policy, SecretKey
from errors import KwError
from identity import Identity, Registry, check_record_document

LIMIT = 8 * 1024 * 1024
FORMAT = "kw-recovery-key/1"


def _derive(passphrase: str, kdf: dict[str, Any]) -> bytes:
    return Argon2id(
        salt=encoding.b64decode(kdf["salt"]), length=32,
        iterations=kdf["t"], lanes=kdf["p"], memory_cost=kdf["m_kib"],
    ).derive(passphrase.encode("utf-8"))


def _cipher(document: dict[str, Any], passphrase: str) -> Any:
    # A 24-byte nonce selects XChaCha20-Poly1305 in this library.
    cipher = ChaCha20_Poly1305.new(
        key=_derive(passphrase, document["kdf"]), nonce=encoding.b64decode(document["nonce"])
    )
    public = {name: value for name, value in document.items() if name != "ciphertext"}
    cipher.update(b"koinoweave/2/recovery-file\n" + encoding.canonicalize(public))
    return cipher


def seal(document: dict[str, Any], passphrase: str, secret: bytes) -> dict[str, Any]:
    """Fill in ``ciphertext`` (test corpus only)."""
    ciphertext, tag = _cipher(document, passphrase).encrypt_and_digest(secret)
    return {**document, "ciphertext": encoding.b64encode(ciphertext + tag)}


def open_file(raw: bytes, passphrase: str) -> tuple[SecretKey, Identity]:
    """Open, and check the chain cryptographically but without policy."""
    document = encoding.parse_strict(raw, LIMIT)
    if not isinstance(document.get("format"), str):
        raise KwError(errors.STRUCTURE, "format")
    if document["format"] != FORMAT:
        raise KwError(errors.PROTOCOL, document["format"])
    schema.check_schema("recovery-key", document)
    sealed = encoding.b64decode(document["ciphertext"])
    try:
        secret = _cipher(document, passphrase).decrypt_and_verify(sealed[:-16], sealed[-16:])
    except ValueError as exc:
        raise KwError(errors.RECOVERY_OPEN, "passphrase or content") from exc
    key = SecretKey(SLH, secret)
    chain = document["chain"]
    # The chain speaks for its own identity here; the file's identity_id is compared afterwards.
    name = chain[0].get("identity_id")
    registry = Registry()
    previous: str | None = None
    for raw_record in chain:  # one complete record after the other; the first failure is the result
        record = check_record_document(raw_record)
        if record.parent != previous:
            raise KwError(errors.RECORD, "record does not follow the one before it")
        for issue in registry.import_records(name, [raw_record], Policy(), False):
            raise KwError(str(issue["code"]), "chain")
        previous = record.digest
    identity = registry.identities[name]
    line = identity.line(previous)
    if line[0].type not in ("genesis", "recover"):
        raise KwError(errors.RECORD, "chain does not end at a recover or genesis")
    if document["identity_id"] != name:
        raise KwError(errors.KEY_MISMATCH, "identity_id")
    if Identity.recovery_in_force(line) != key.public:
        raise KwError(errors.KEY_MISMATCH, "secret is not the recovery key in force")
    return key, identity
