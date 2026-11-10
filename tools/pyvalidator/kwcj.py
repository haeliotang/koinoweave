# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""KW-CJ v1 canonical JSON for signing.

This module is the independent Python implementation of ``docs/protocols/
canonical-encoding.md`` (KW-CJ v1). It deliberately implements the small
restricted profile described there rather than a general RFC 8785
canonicalizer:

* UTF-8 output, no byte-order mark, no insignificant whitespace;
* object members sorted by the UTF-16 code-unit sequence of their names;
* ECMAScript ``JSON.stringify`` string escaping
  (``\" \\\\ \\b \\t \\n \\f \\r``; other U+0000-U+001F as lowercase
  ``\\u00xx``; every other code point emitted literally);
* integers only: values must fit the union of signed 64-bit and unsigned
  64-bit integer ranges. ``bool`` is not a number, floats are rejected, and
  ``null`` is only the JSON ``null`` literal;
* arrays and nested objects are encoded recursively.

The canonicalization primitives are used only for *signature payloads* and
for the canonicalization vectors in ``fixtures/contract/canonicalization.json``.
Wire formats may be pretty-printed JSON; verifiers canonicalize before
verifying.

Signature coverage helpers live here as well so that there is exactly one
definition of "the bytes that were signed":

* ``capability_signing_payload`` - envelope with ``signature.value`` removed;
* ``receipt_executor_signing_payload`` - receipt with ``signature.value``
  removed (witness signatures stay covered);
* ``receipt_witness_signing_payload`` - receipt with the whole ``signature``
  member removed and every ``witnesses[i].value`` removed.

Known v0.1 limitation (documented in the protocol, tracked as G0-H1): duplicate
object member names are not detected; the JSON parser used by the validator is
last-value-wins. No fixture relies on duplicate members.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

__all__ = [
    "CanonicalizationError",
    "I64_MIN",
    "I64_MAX",
    "U64_MAX",
    "canonicalize",
    "canonicalize_text",
    "canonicalize_signing_payload",
    "canonical_sha256",
    "capability_digest",
    "capability_signing_payload",
    "receipt_executor_signing_payload",
    "receipt_witness_signing_payload",
]

# KW-CJ v1 rule 6: integers must be exactly representable as a signed 64-bit or
# an unsigned 64-bit integer. The union is therefore [-2**63, 2**64 - 1].
I64_MIN = -(2 ** 63)
I64_MAX = 2 ** 63 - 1
U64_MAX = 2 ** 64 - 1


class CanonicalizationError(ValueError):
    """The value cannot be represented under KW-CJ v1."""


_STRING_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _utf16_code_unit_key(name: str) -> bytes:
    """Sort key producing UTF-16 code-unit order for an object member name.

    UTF-16 big-endian encodes each code unit as two bytes, so lexicographic
    byte comparison of the encoded names is exactly the RFC 8785 ordering.
    Lone surrogates are rejected later by :func:`_escape_string`; the
    ``surrogatepass`` handler only keeps the sort key total for such names.
    """
    if not isinstance(name, str):
        raise CanonicalizationError(
            "object member names must be strings, got %s" % type(name).__name__
        )
    return name.encode("utf-16-be", "surrogatepass")


def _escape_string(value: str) -> str:
    """Emit an ECMAScript ``JSON.stringify`` escaped JSON string literal."""
    chunks = ['"']
    for character in value:
        escaped = _STRING_ESCAPES.get(character)
        if escaped is not None:
            chunks.append(escaped)
            continue
        code_point = ord(character)
        if code_point < 0x20:
            # Rule 5: other U+0000-U+001F code points use lowercase \u00xx.
            chunks.append("\\u%04x" % code_point)
        elif 0xD800 <= code_point <= 0xDFFF:
            # A lone surrogate is not a Unicode scalar value and cannot be
            # encoded as UTF-8; JSON artifacts of this protocol never carry it.
            raise CanonicalizationError(
                "string contains a lone Unicode surrogate (U+%04X); KW-CJ v1 "
                "output must be valid UTF-8" % code_point
            )
        else:
            # Rule 5: all other code points are emitted literally (this
            # includes U+007F DEL, U+2028 and U+2029).
            chunks.append(character)
    chunks.append('"')
    return "".join(chunks)


def _render_integer(value: int) -> str:
    if value < I64_MIN or value > U64_MAX:
        raise CanonicalizationError(
            "integer %d is outside the KW-CJ v1 range [%d, %d] "
            "(signed 64-bit minimum to unsigned 64-bit maximum)"
            % (value, I64_MIN, U64_MAX)
        )
    return str(value)


def _emit(value: Any, chunks: list[str]) -> None:
    if value is None:
        chunks.append("null")
        return
    if value is True:
        chunks.append("true")
        return
    if value is False:
        chunks.append("false")
        return
    if isinstance(value, str):
        chunks.append(_escape_string(value))
        return
    if isinstance(value, float):
        raise CanonicalizationError(
            "floating-point numbers are not supported by KW-CJ v1 "
            "(integers only); got %r" % (value,)
        )
    if isinstance(value, int):
        chunks.append(_render_integer(value))
        return
    if isinstance(value, list):
        chunks.append("[")
        for index, item in enumerate(value):
            if index:
                chunks.append(",")
            _emit(item, chunks)
        chunks.append("]")
        return
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError(
                    "object member names must be strings, got %s"
                    % type(key).__name__
                )
        chunks.append("{")
        for index, key in enumerate(sorted(value, key=_utf16_code_unit_key)):
            if index:
                chunks.append(",")
            chunks.append(_escape_string(key))
            chunks.append(":")
            _emit(value[key], chunks)
        chunks.append("}")
        return
    raise CanonicalizationError(
        "unsupported JSON value type: %s" % type(value).__name__
    )


def canonicalize(value: Any) -> bytes:
    """Return the KW-CJ v1 canonical UTF-8 bytes for a JSON value.

    This is the general recursive encoder. Signed protocol artifacts always
    have an object at the top level (rule 2); use
    :func:`canonicalize_signing_payload` for those so that rule is enforced.
    """
    chunks: list[str] = []
    _emit(value, chunks)
    return "".join(chunks).encode("utf-8")


def canonicalize_text(value: Any) -> str:
    """Like :func:`canonicalize` but returns the canonical string."""
    chunks: list[str] = []
    _emit(value, chunks)
    return "".join(chunks)


def canonicalize_signing_payload(value: Any) -> bytes:
    """Canonicalize a signature payload, enforcing rule 2 (object top level)."""
    if not isinstance(value, dict):
        raise CanonicalizationError(
            "KW-CJ v1 signing payloads must have a JSON object at the top "
            "level, got %s" % type(value).__name__
        )
    return canonicalize(value)


def canonical_sha256(canonical_bytes: bytes) -> str:
    """Return ``sha256:<lowercase hex>`` for canonical UTF-8 bytes."""
    return "sha256:" + hashlib.sha256(canonical_bytes).hexdigest()


def _drop_signature_value(artifact: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(artifact, dict):
        raise CanonicalizationError(
            "signing payload source must be a JSON object, got %s"
            % type(artifact).__name__
        )
    signature = artifact.get("signature")
    if not isinstance(signature, dict):
        raise CanonicalizationError(
            "signing payload source must contain an object 'signature' member"
        )
    payload = dict(artifact)
    payload["signature"] = {
        member: value for member, value in signature.items() if member != "value"
    }
    return payload


def capability_signing_payload(envelope: Mapping[str, Any]) -> bytes:
    """KW-001 bytes signed by the issuer: envelope minus ``signature.value``."""
    return canonicalize_signing_payload(_drop_signature_value(envelope))


def receipt_executor_signing_payload(receipt: Mapping[str, Any]) -> bytes:
    """KW-002 bytes signed by the executor: receipt minus ``signature.value``."""
    return canonicalize_signing_payload(_drop_signature_value(receipt))


def receipt_witness_signing_payload(receipt: Mapping[str, Any]) -> bytes:
    """KW-002 bytes signed by each witness.

    The whole ``signature`` member is removed and every ``witnesses[i].value``
    is removed. Every witness therefore signs the same bytes: the claim plus
    the set of co-witness key ids, without any signature bytes.
    """
    if not isinstance(receipt, dict):
        raise CanonicalizationError(
            "witness signing payload source must be a JSON object, got %s"
            % type(receipt).__name__
        )
    witnesses = receipt.get("witnesses")
    if not isinstance(witnesses, list):
        raise CanonicalizationError(
            "witness signing payload source must contain a 'witnesses' array"
        )
    payload = {member: value for member, value in receipt.items() if member != "signature"}
    stripped_witnesses: list[dict[str, Any]] = []
    for index, witness in enumerate(witnesses):
        if not isinstance(witness, dict):
            raise CanonicalizationError(
                "witnesses[%d] must be an object, got %s"
                % (index, type(witness).__name__)
            )
        stripped_witnesses.append(
            {member: value for member, value in witness.items() if member != "value"}
        )
    payload["witnesses"] = stripped_witnesses
    return canonicalize_signing_payload(payload)


def capability_digest(envelope: Mapping[str, Any]) -> str:
    """``sha256:<hex>`` over KW-CJ of the *complete* envelope (with signature).

    This is the digest form receipts reference (``source_capability_digest``).
    """
    if not isinstance(envelope, dict):
        raise CanonicalizationError(
            "capability digest source must be a JSON object, got %s"
            % type(envelope).__name__
        )
    return canonical_sha256(canonicalize(envelope))
