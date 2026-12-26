# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Suites, keys, purposes, policy and signatures (docs/protocols/signatures-0.2.md).

ML-DSA, ECDSA and Ed25519 come from ``cryptography`` (OpenSSL). SLH-DSA comes from
``pycryptodome``, the only primitive taken from it here: its ML-DSA shares an origin with
AWS-LC, which production uses, and would not be an independent check.
"""

from __future__ import annotations

import functools
import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa

import errors
from errors import KwError

P384 = "id-MLDSA87-ECDSA-P384-SHA512"
ED25519 = "id-MLDSA65-Ed25519-SHA512"
SLH = "SLH-DSA-SHA2-192s"

# suite: (public, secret, signature minimum, signature maximum), in bytes
SIZES = {P384: (2689, 96, 4635, 4731), ED25519: (1984, 64, 3373, 3373), SLH: (48, 96, 16224, 16224)}
SUITES = tuple(SIZES)
COMPOSITES = (P384, ED25519)
# composite suite: (label, ML-DSA public key length, ML-DSA signature length)
COMPOSITE = {
    P384: (b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", 2592, 4627),
    ED25519: (b"COMPSIG-MLDSA65-Ed25519-SHA512", 1952, 3309),
}

PURPOSES = (
    "capability-issue", "receipt-execute", "receipt-witness", "identity-control",
    "identity-proof-of-possession", "identity-recovery", "ledger-checkpoint", "interop-key-binding",
)

P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)
ED25519_P = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_REFUSED = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
))


def sha256(domain: bytes, data: bytes) -> str:
    return hashlib.sha256(domain + data).hexdigest()


def context(purpose: str) -> bytes:
    if purpose not in PURPOSES:
        raise ValueError(purpose)
    return b"koinoweave/2/" + purpose.encode("ascii")


# --- Ed25519 and ECDSA rules -------------------------------------------------------------


def ed25519_encoding_ok(encoded: bytes) -> bool:
    if len(encoded) != 32:
        return False
    cleared = encoded[:31] + bytes([encoded[31] & 0x7F])
    return int.from_bytes(cleared, "little") < ED25519_P and cleared not in ED25519_REFUSED


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or not ed25519_encoding_ok(public) or not ed25519_encoding_ok(signature[:32]):
        return False
    if int.from_bytes(signature[32:], "little") >= ED25519_L:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _der_integer(value: int) -> bytes:
    body = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return b"\x02" + bytes([len(body)]) + body


def der_encode(r: int, s: int) -> bytes:
    body = _der_integer(r) + _der_integer(s)
    assert len(body) < 128  # P-384: at most 2 * (2 + 49)
    return b"\x30" + bytes([len(body)]) + body


def der_decode(data: bytes) -> tuple[int, int] | None:
    """Return (r, s) if ``data`` is exactly the DER encoding of a pair in 1..n-1."""
    if not 8 <= len(data) <= 104 or data[0] != 0x30 or data[1] != len(data) - 2:
        return None
    values, position = [], 2
    for _ in range(2):
        if position + 2 > len(data) or data[position] != 0x02:
            return None
        end = position + 2 + data[position + 1]
        body = data[position + 2 : end]
        if end > len(data) or not body:
            return None
        values.append(int.from_bytes(body, "big", signed=True))
        position = end
    r, s = values
    if not (1 <= r < P384_ORDER and 1 <= s < P384_ORDER) or der_encode(r, s) != data:
        return None
    return r, s


def _ecdsa_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if der_decode(signature) is None:
        return False
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public)
        key.verify(signature, message, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        return False
    return True


def _mldsa_verify(suite: str, public: bytes, message: bytes, signature: bytes, ctx: bytes) -> bool:
    kind = mldsa.MLDSA87PublicKey if suite == P384 else mldsa.MLDSA65PublicKey
    try:
        kind.from_public_bytes(public).verify(signature, message, ctx)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- Composite and SLH-DSA ----------------------------------------------------------------


def composite_message(suite: str, ctx: bytes, message: bytes) -> bytes:
    """M' of RFC 10073."""
    label = COMPOSITE[suite][0]
    if len(ctx) > 255:
        raise ValueError("context too long")
    return (
        b"CompositeAlgorithmSignatures2025" + label + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()
    )


@functools.lru_cache(maxsize=None)  # a pure function; a corpus repeats the same chains many times
def raw_verify(suite: str, public: bytes, ctx: bytes, message: bytes, signature: bytes) -> bool:
    """Verify under an arbitrary context (needed for the published vectors)."""
    size, _, low, high = SIZES[suite]
    if len(public) != size or not low <= len(signature) <= high:
        return False
    if suite == SLH:
        try:
            key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHA2_192s, pk=public)
            slhdsa.new(key, context=ctx).verify(message, signature)
        except ValueError:
            return False
        return True
    label, key_split, signature_split = COMPOSITE[suite]
    prepared = composite_message(suite, ctx, message)
    # Both halves are always evaluated; the result does not say which one failed.
    lattice = _mldsa_verify(suite, public[:key_split], prepared, signature[:signature_split], label)
    classic = (_ecdsa_verify if suite == P384 else ed25519_verify)(
        public[key_split:], prepared, signature[signature_split:]
    )
    return lattice and classic


@dataclass(frozen=True)
class PublicKey:
    suite: str
    data: bytes

    @classmethod
    def build(cls, suite: str, data: bytes) -> "PublicKey":
        """Strict construction, section 5."""
        if suite not in SIZES:
            raise KwError(errors.SUITE_UNKNOWN, suite)
        if len(data) != SIZES[suite][0]:
            raise KwError(errors.PUBLIC_KEY, "length %d" % len(data))
        if suite == P384:
            point = data[2592:]
            if point[0] != 0x04:
                raise KwError(errors.PUBLIC_KEY, "P-384 point is not uncompressed")
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
            except ValueError as exc:
                raise KwError(errors.PUBLIC_KEY, "P-384 point is not on the curve") from exc
        elif suite == ED25519 and not ed25519_encoding_ok(data[1952:]):
            raise KwError(errors.PUBLIC_KEY, "Ed25519 encoding rule")
        return cls(suite, data)

    @property
    def key_id(self) -> str:
        return "kwk2-" + sha256(b"koinoweave/2/key-id\n" + self.suite.encode("ascii") + b"\n", self.data)

    @property
    def component_digests(self) -> tuple[str, ...]:
        if self.suite == SLH:
            parts = (self.data,)
        else:
            split = COMPOSITE[self.suite][1]
            parts = (self.data[:split], self.data[split:])
        return tuple(sha256(b"koinoweave/2/key-component\n", part) for part in parts)

    def verify(self, purpose: str, message: bytes, signature: bytes) -> None:
        if not raw_verify(self.suite, self.data, context(purpose), message, signature):
            raise KwError(errors.SIGNATURE, purpose)


# --- Secret keys (test keys and recovery files only) -------------------------------------

_SEC1_HEAD = bytes.fromhex("303e0201010430")
_SEC1_TAIL = bytes.fromhex("a00706052b81040022")


class SecretKey:
    """A secret in the one encoding of section 6. Not constant time; for tests and tools."""

    def __init__(self, suite: str, data: bytes) -> None:
        if suite not in SIZES:
            raise KwError(errors.SUITE_UNKNOWN, suite)
        if len(data) != SIZES[suite][1]:
            raise KwError(errors.SECRET_KEY, "length")
        self.suite, self.data = suite, data
        if suite == SLH:
            try:  # recomputes PK.root and compares it
                self._key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHA2_192s, sk=data)
            except ValueError as exc:
                raise KwError(errors.SECRET_KEY, "PK.root") from exc
            public = self._key.pk
        elif suite == ED25519:
            self._lattice = mldsa.MLDSA65PrivateKey.from_seed_bytes(data[:32])
            self._classic = ed25519.Ed25519PrivateKey.from_private_bytes(data[32:])
            public = self._lattice.public_key().public_bytes_raw() + self._classic.public_key().public_bytes_raw()
        else:
            der = data[32:]
            scalar = int.from_bytes(der[7:55], "big")
            if der[:7] != _SEC1_HEAD or der[55:] != _SEC1_TAIL or not 1 <= scalar < P384_ORDER:
                raise KwError(errors.SECRET_KEY, "ECPrivateKey")
            self._lattice = mldsa.MLDSA87PrivateKey.from_seed_bytes(data[:32])
            self._classic = serialization.load_der_private_key(der, None)
            public = self._lattice.public_key().public_bytes_raw() + self._classic.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        self.public = PublicKey.build(suite, public)

    @staticmethod
    def encode_p384(seed: bytes, scalar: int) -> bytes:
        return seed + _SEC1_HEAD + scalar.to_bytes(48, "big") + _SEC1_TAIL

    def halves(self, ctx: bytes, message: bytes) -> tuple[bytes, bytes]:
        prepared = composite_message(self.suite, ctx, message)
        lattice = self._lattice.sign(prepared, COMPOSITE[self.suite][0])
        if self.suite == P384:
            return lattice, self._classic.sign(prepared, ec.ECDSA(hashes.SHA384()))
        return lattice, self._classic.sign(prepared)

    def sign(self, purpose: str, message: bytes) -> bytes:
        if self.suite == SLH:
            # Deterministic, so that a test corpus can be repeated; production signs hedged.
            return slhdsa.new(self._key, context=context(purpose), deterministic=True).sign(message)
        return b"".join(self.halves(context(purpose), message))


# --- Policy -------------------------------------------------------------------------------

_LEVELS = ("Forbidden", "HistoryOnly", "Allowed", "Preferred")


IDENTITY_PURPOSES = ("identity-control", "identity-proof-of-possession", "identity-recovery")


def _builtin_status(suite: str, purpose: str) -> str:
    if (suite == SLH) != (purpose == "identity-recovery"):
        return "Forbidden"
    return "Allowed" if suite == ED25519 else "Preferred"


class Policy:
    """Built-in 0.2 policy plus tightenings that only lower a status."""

    def __init__(self) -> None:
        self._status = {(s, p): _builtin_status(s, p) for s in SUITES for p in PURPOSES}

    def status(self, suite: str, purpose: str) -> str:
        return self._status[suite, purpose]

    def tighten(self, suite: str, status: str = "Forbidden", purpose: str | None = None) -> None:
        if suite not in SIZES:
            raise KwError(errors.SUITE_UNKNOWN, suite)
        for name in PURPOSES if purpose is None else (purpose,):
            if _LEVELS.index(status) < _LEVELS.index(self._status[suite, name]):
                self._status[suite, name] = status

    def permits(self, suite: str, purpose: str, usage: str) -> bool:
        status = self._status[suite, purpose]
        if usage == "VouchedHistory":
            # Tightenings do not matter here, the built-in policy does: no other key can act as recovery root.
            return purpose in IDENTITY_PURPOSES and _builtin_status(suite, purpose) != "Forbidden"
        if usage == "History":
            return status != "Forbidden"
        if usage == "New":
            return status in ("Allowed", "Preferred")
        raise ValueError(usage)
