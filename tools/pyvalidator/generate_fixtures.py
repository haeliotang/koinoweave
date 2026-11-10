#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Deterministic generator for ``fixtures/contract/`` (Gate G0 fixtures).

The generator is the single source of truth for the contract fixture set:

* ``keys.json`` - public Ed25519 test-vector keys (``kw-test-keys/1``);
* ``positive/`` + ``negative/`` fixture documents, pretty-printed JSON;
* ``canonicalization.json`` - KW-CJ v1 vectors (see ``canonical_vectors.py``);
* ``cases.json`` - the ``kw-fixture-manifest/1`` manifest;
* ``README.md`` - regeneration instructions and the test-only key warning.

Everything is derived deterministically from public strings:

* ``seed_hex = sha256(b"koinoweave-test-key:" + key_id.encode("utf-8")).hexdigest()``
* fixture UUIDs = first 16 bytes of ``sha256(fixture id)`` with UUID v4
  version/variant bits set;
* digests = ``sha256:<hex>`` over fixed descriptive strings;
* Ed25519 signatures are deterministic (RFC 8032).

Before writing anything, the generator runs ``tools/pyvalidator/validator.py``
over every generated case in memory and asserts that the pipeline returns
exactly the declared ``expected`` outcome and, for negatives, exactly the
declared error code. A mismatch aborts without writing the manifest.

Run from the repository root::

    python3 tools/pyvalidator/generate_fixtures.py
    python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_PYVALIDATOR_DIR = Path(__file__).resolve().parent
if str(_PYVALIDATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_PYVALIDATOR_DIR))

import canonical_vectors
import kwcj
import validator as kw_validator

__all__ = [
    "FIXTURES_DIR",
    "main",
    "build_cases",
    "build_keys_document",
]

REPO_ROOT = _PYVALIDATOR_DIR.parents[1]
FIXTURES_DIR = REPO_ROOT / "fixtures" / "contract"

KEYS_FORMAT = "kw-test-keys/1"
MANIFEST_FORMAT = "kw-fixture-manifest/1"
CANONICAL_FORMAT = canonical_vectors.FORMAT
MANIFEST_GENERATED_BY = "tools/pyvalidator/generate_fixtures.py"

TEST_KEY_NOTE = "TEST ONLY - PUBLIC TEST VECTORS, NOT SECRETS FOR DEPLOYMENT"
SEED_PREFIX = b"koinoweave-test-key:"

ISSUER_KEY_ID = "kw-test-issuer-1"
EXECUTOR_KEY_ID = "kw-test-device-1"
WITNESS_KEY_IDS = ("kw-test-witness-1", "kw-test-witness-2")

# Deliberately absent from keys.json; used by KW-1006 fixtures.
UNKNOWN_ISSUER_KEY_ID = "kw-test-issuer-unknown"
UNKNOWN_EXECUTOR_KEY_ID = "kw-test-device-unknown"
UNKNOWN_WITNESS_KEY_ID = "kw-test-witness-unknown"

KEY_DEFINITIONS: tuple[tuple[str, str], ...] = (
    (ISSUER_KEY_ID, "issuer"),
    (EXECUTOR_KEY_ID, "device"),
    (WITNESS_KEY_IDS[0], "witness"),
    (WITNESS_KEY_IDS[1], "witness"),
)

# Realistic fixed values shared by the fixture corpus.
NOT_BEFORE = "2026-11-07T00:00:00Z"
EXPIRES_AT = "2026-11-14T00:00:00Z"
EXECUTED_AT = "2026-11-08T12:00:00Z"

_KEYS_CACHE: dict[str, Ed25519PrivateKey] = {}


# ---------------------------------------------------------------------------
# Deterministic key material
# ---------------------------------------------------------------------------


def seed_hex(key_id: str) -> str:
    """The documented deterministic seed for a test-only key id."""
    return hashlib.sha256(SEED_PREFIX + key_id.encode("utf-8")).hexdigest()


def private_key(key_id: str) -> Ed25519PrivateKey:
    cached = _KEYS_CACHE.get(key_id)
    if cached is None:
        cached = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex(key_id)))
        _KEYS_CACHE[key_id] = cached
    return cached


def public_key_hex(key_id: str) -> str:
    return private_key(key_id).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    ).hex()


def build_keys_document() -> dict[str, Any]:
    """Build the ``kw-test-keys/1`` public test-vector document."""
    return {
        "format": KEYS_FORMAT,
        "note": TEST_KEY_NOTE,
        "keys": [
            {
                "key_id": key_id,
                "role": role,
                "seed_hex": seed_hex(key_id),
                "public_key_hex": public_key_hex(key_id),
            }
            for key_id, role in KEY_DEFINITIONS
        ],
    }


# ---------------------------------------------------------------------------
# Deterministic ids and digests
# ---------------------------------------------------------------------------


def deterministic_uuid(label: str) -> str:
    """UUID v4-pattern value derived from sha256(label)."""
    raw = bytearray(hashlib.sha256(label.encode("utf-8")).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40  # version 4
    raw[8] = (raw[8] & 0x3F) | 0x80  # RFC 4122 variant
    return str(uuid.UUID(bytes=bytes(raw)))


def deterministic_digest(label: str) -> str:
    """``sha256:<lowercase hex>`` over a fixed descriptive string."""
    return "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()


def _b64(signature: bytes) -> str:
    return base64.b64encode(signature).decode("ascii")


def _flip_base64(value: str) -> str:
    """Change one base64 character, keeping the 88-char ``...==`` pattern."""
    if not value:
        raise SystemExit("cannot flip an empty base64 signature")
    characters = list(value)
    characters[0] = "A" if characters[0] != "A" else "B"
    flipped = "".join(characters)
    if flipped == value:
        raise SystemExit("base64 signature flip did not change the value")
    return flipped


# A syntactically valid (schema-pattern-matching) but cryptographically
# meaningless Ed25519 signature, used only where the fixture intentionally
# cannot be signed because it is structurally invalid (P2 fails first).
_PLACEHOLDER_SIGNATURE = _b64(bytes(64))


# ---------------------------------------------------------------------------
# Signing helpers (always over kwcj.py payloads)
# ---------------------------------------------------------------------------


def sign_capability(
    envelope: dict[str, Any],
    signer: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    signer = signer or private_key(ISSUER_KEY_ID)
    envelope["signature"]["value"] = ""
    envelope["signature"]["value"] = _b64(
        signer.sign(kwcj.capability_signing_payload(envelope))
    )
    return envelope


def sign_receipt(
    receipt: dict[str, Any],
    executor: Ed25519PrivateKey | None = None,
    witness_signers: list[Ed25519PrivateKey] | None = None,
) -> dict[str, Any]:
    executor = executor or private_key(EXECUTOR_KEY_ID)
    if witness_signers is None:
        witness_signers = [private_key(w["key_id"]) for w in receipt["witnesses"]]
    if len(witness_signers) != len(receipt["witnesses"]):
        raise SystemExit(
            "sign_receipt: %d signers for %d witnesses"
            % (len(witness_signers), len(receipt["witnesses"]))
        )
    for witness in receipt["witnesses"]:
        witness["value"] = ""
    witness_payload = kwcj.receipt_witness_signing_payload(receipt)
    for witness, signer in zip(receipt["witnesses"], witness_signers):
        witness["value"] = _b64(signer.sign(witness_payload))
    receipt["signature"]["value"] = ""
    receipt["signature"]["value"] = _b64(
        executor.sign(kwcj.receipt_executor_signing_payload(receipt))
    )
    return receipt


def resign_executor(
    receipt: dict[str, Any],
    executor: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    executor = executor or private_key(EXECUTOR_KEY_ID)
    receipt["signature"]["value"] = ""
    receipt["signature"]["value"] = _b64(
        executor.sign(kwcj.receipt_executor_signing_payload(receipt))
    )
    return receipt


# ---------------------------------------------------------------------------
# Artifact builders
# ---------------------------------------------------------------------------


def base_capability(
    label: str,
    *,
    all_constraints: bool = False,
    protocol: str = "kw-capability",
    version: str = "0.1.0",
    not_before: str = NOT_BEFORE,
    expires_at: str = EXPIRES_AT,
) -> dict[str, Any]:
    constraints: dict[str, Any] = {
        "not_before": not_before,
        "expires_at": expires_at,
        "maximum_offline_uses": 2,
    }
    if all_constraints:
        constraints["minimum_witnesses"] = 2
        constraints["allow_pending_review"] = True
        constraints["time_policy"] = "STRICT"
    return {
        "protocol": protocol,
        "version": version,
        "envelope_id": deterministic_uuid(label),
        "source": {
            "system": "test",
            "contract_version": "0.1.0",
            "record_digest": deterministic_digest("source-record:" + label),
        },
        "authority": {
            "issuer_id": ISSUER_KEY_ID,
            "key_id": ISSUER_KEY_ID,
            "policy_digest": deterministic_digest("policy:" + label),
            "authorization_digest": deterministic_digest("authorization:" + label),
        },
        "capability": {
            "ticket_ref": "KW-TEST-FOOD-0001",
            "action": "RELEASE_RESOURCE",
            "resource_class": "FOOD",
            "unit": "RATION",
            "maximum_quantity": 10,
        },
        "constraints": constraints,
        "signature": {"algorithm": "Ed25519", "value": ""},
    }


def base_receipt(
    label: str,
    *,
    witness_count: int = 2,
    privacy: dict[str, Any] | None = None,
    status: str = "LOCALLY_COMPLETED",
    time_confidence: str = "TRUSTED_ANCHOR",
    causality_count: int = 1,
    protocol: str = "kw-execution-receipt",
    version: str = "0.1.0",
    executed_at: str = EXECUTED_AT,
) -> dict[str, Any]:
    if witness_count > len(WITNESS_KEY_IDS):
        raise SystemExit(
            "base_receipt supports at most %d witnesses" % len(WITNESS_KEY_IDS)
        )
    receipt: dict[str, Any] = {
        "protocol": protocol,
        "version": version,
        "receipt_id": deterministic_uuid("receipt:" + label),
        "source_capability_digest": deterministic_digest("capability-digest:" + label),
        "operation_id": deterministic_uuid("operation:" + label),
        "resource": {"class": "FOOD", "quantity": 4, "unit": "RATION"},
        "execution": {
            "status": status,
            "evidence_digest": deterministic_digest("evidence:" + label),
            "evidence_kind": "DELIVERY_ATTESTATION",
            "time_confidence": time_confidence,
            "executed_at": executed_at,
        },
    }
    if privacy is not None:
        receipt["privacy"] = copy.deepcopy(privacy)
    receipt["causality"] = {
        "parent_event_digests": [
            deterministic_digest("parent-event:%s:%d" % (label, index))
            for index in range(causality_count)
        ]
    }
    receipt["witnesses"] = [
        {
            "key_id": WITNESS_KEY_IDS[index],
            "algorithm": "Ed25519",
            "value": "",
        }
        for index in range(witness_count)
    ]
    receipt["signature"] = {"key_id": EXECUTOR_KEY_ID, "algorithm": "Ed25519", "value": ""}
    return receipt


def signed_capability(label: str, *, all_constraints: bool = False) -> dict[str, Any]:
    return sign_capability(
        base_capability(label, all_constraints=all_constraints)
    )


# ---------------------------------------------------------------------------
# Case construction and serialization
# ---------------------------------------------------------------------------


def _pretty_json(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _reverse_member_order(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            member: _reverse_member_order(value[member])
            for member in reversed(list(value))
        }
    if isinstance(value, list):
        return [_reverse_member_order(item) for item in value]
    return value


def _reformatted_json(document: dict[str, Any]) -> str:
    """Pretty JSON with recursively reversed member order and 4-space indent.

    Semantic value is unchanged, so a signature produced over the canonical
    payload must still verify: wire formatting is not part of signature
    coverage.
    """
    return json.dumps(_reverse_member_order(document), indent=4, ensure_ascii=False) + "\n"


def make_case(
    case_id: str,
    kind: str,
    filename: str,
    expected: str,
    error: str | None,
    *,
    document: dict[str, Any] | None = None,
    text: str | None = None,
    format_style: str = "pretty",
) -> dict[str, Any]:
    if expected not in ("VALID", "INVALID"):
        raise SystemExit("case %r: invalid expected value %r" % (case_id, expected))
    if expected == "VALID":
        if error is not None:
            raise SystemExit("case %r: VALID cases must not declare an error" % case_id)
    else:
        if error not in kw_validator.VALIDATION_ERROR_CODES:
            raise SystemExit(
                "case %r: INVALID case error %r is outside the validation subset %r"
                % (case_id, error, sorted(kw_validator.VALIDATION_ERROR_CODES))
            )
    if (document is None) == (text is None):
        raise SystemExit("case %r: exactly one of document/text is required" % case_id)
    if text is not None:
        if not isinstance(text, str):
            raise SystemExit("case %r: text fixtures must be strings" % case_id)
        content = text
    elif format_style == "pretty":
        content = _pretty_json(document)  # type: ignore[arg-type]
    elif format_style == "reformatted":
        content = _reformatted_json(document)  # type: ignore[arg-type]
    else:
        raise SystemExit("case %r: unknown format style %r" % (case_id, format_style))
    return {
        "id": case_id,
        "kind": kind,
        "file": filename,
        "expected": expected,
        "error": error,
        "content": content,
    }


# ---------------------------------------------------------------------------
# Positive fixtures
# ---------------------------------------------------------------------------


def _positive_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # --- capability positives ---------------------------------------------
    capability_minimal = signed_capability("cap-001")
    cases.append(
        make_case(
            "cap-positive-001",
            "capability",
            "positive/capability-001-minimal.json",
            "VALID",
            None,
            document=capability_minimal,
        )
    )

    capability_full = signed_capability("cap-002", all_constraints=True)
    cases.append(
        make_case(
            "cap-positive-002",
            "capability",
            "positive/capability-002-all-constraints.json",
            "VALID",
            None,
            document=capability_full,
        )
    )

    # Same semantics, deliberately reformatted wire JSON: the verifier must
    # canonicalize before verifying, so formatting/order cannot matter.
    capability_reformatted = signed_capability("cap-003", all_constraints=True)
    cases.append(
        make_case(
            "cap-positive-003",
            "capability",
            "positive/capability-003-reformatted.json",
            "VALID",
            None,
            document=capability_reformatted,
            format_style="reformatted",
        )
    )

    # Patch releases are accepted (P4) and P2b accepts up to 9 fractional
    # timestamp digits: both properties are part of the validation contract, so
    # they deserve positive fixtures rather than only negative ones.
    capability_patch = signed_capability("cap-004", all_constraints=True)
    capability_patch["version"] = "0.1.7"
    capability_patch["constraints"]["not_before"] = "2026-11-07T00:00:00.123456789Z"
    capability_patch["constraints"]["expires_at"] = "2026-11-14T00:00:00.000000001Z"
    sign_capability(capability_patch)
    cases.append(
        make_case(
            "cap-positive-004",
            "capability",
            "positive/capability-004-patch-version-fractional-time.json",
            "VALID",
            None,
            document=capability_patch,
        )
    )

    # --- receipt positives ------------------------------------------------
    receipt_zero = sign_receipt(base_receipt("receipt-001", witness_count=0))
    cases.append(
        make_case(
            "receipt-positive-001",
            "receipt",
            "positive/receipt-001-zero-witnesses.json",
            "VALID",
            None,
            document=receipt_zero,
        )
    )

    receipt_two = sign_receipt(base_receipt("receipt-002", witness_count=2))
    cases.append(
        make_case(
            "receipt-positive-002",
            "receipt",
            "positive/receipt-002-two-witnesses.json",
            "VALID",
            None,
            document=receipt_two,
        )
    )

    receipt_privacy = sign_receipt(
        base_receipt(
            "receipt-003",
            witness_count=2,
            privacy={"disclosure_policy": "MINIMAL"},
        )
    )
    cases.append(
        make_case(
            "receipt-positive-003",
            "receipt",
            "positive/receipt-003-privacy-minimal.json",
            "VALID",
            None,
            document=receipt_privacy,
        )
    )

    receipt_pending = sign_receipt(
        base_receipt(
            "receipt-004",
            witness_count=2,
            privacy={"disclosure_policy": "NONE"},
            status="PENDING_REVIEW",
            time_confidence="DEGRADED",
            causality_count=2,
        )
    )
    cases.append(
        make_case(
            "receipt-positive-004",
            "receipt",
            "positive/receipt-004-pending-review.json",
            "VALID",
            None,
            document=receipt_pending,
        )
    )

    receipt_patch = sign_receipt(
        base_receipt(
            "receipt-005",
            witness_count=2,
            version="0.1.12",
            executed_at="2026-11-08T12:00:00.500Z",
        )
    )
    cases.append(
        make_case(
            "receipt-positive-005",
            "receipt",
            "positive/receipt-005-patch-version-fractional-time.json",
            "VALID",
            None,
            document=receipt_patch,
        )
    )

    return cases


# ---------------------------------------------------------------------------
# Negative fixtures - capability (each violates exactly one pipeline rule)
# ---------------------------------------------------------------------------


def _negative_capability_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(number: int, slug: str, error: str, document: dict[str, Any]) -> None:
        cases.append(
            make_case(
                "cap-negative-%03d" % number,
                "capability",
                "negative/capability-%03d-%s.json" % (number, slug),
                "INVALID",
                error,
                document=document,
            )
        )

    # KW-1001: schema violations (P1/P2) and structural semantics (P2b).

    document = copy.deepcopy(signed_capability("cap-neg-001"))
    del document["authority"]
    sign_capability(document)  # signature still valid over the payload; P2 fires
    add(1, "missing-authority", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-002"))
    document["unexpected_field"] = True
    sign_capability(document)
    add(2, "extra-field", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-003"))
    document["envelope_id"] = document["envelope_id"].upper()
    sign_capability(document)
    add(3, "uppercase-envelope-id", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-004"))
    document["capability"]["unit"] = "KILOGRAM"
    sign_capability(document)
    add(4, "invalid-unit-enum", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-005"))
    document["capability"]["maximum_quantity"] = 0
    sign_capability(document)
    add(5, "quantity-zero", "KW-1001", document)

    # A non-integral number cannot be canonicalized (KW-CJ integers only), but
    # schema validation fires first (P2), so this is a KW-1001 fixture.
    document = copy.deepcopy(signed_capability("cap-neg-006"))
    document["capability"]["maximum_quantity"] = 10.5
    document["signature"]["value"] = _PLACEHOLDER_SIGNATURE
    add(6, "quantity-float", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-007"))
    document["constraints"]["not_before"] = "2026-02-30T00:00:00Z"  # pattern-valid
    sign_capability(document)
    add(7, "not-before-calendar-invalid", "KW-1001", document)

    document = copy.deepcopy(signed_capability("cap-neg-008"))
    document["constraints"]["expires_at"] = "2026-13-01T00:00:00Z"  # pattern-valid
    sign_capability(document)
    add(8, "expires-at-calendar-invalid", "KW-1001", document)

    # KW-1002 / KW-1003: structurally valid and correctly signed so the
    # protocol/version steps are reached.

    document = copy.deepcopy(signed_capability("cap-neg-009"))
    document["protocol"] = "kw-capability-v2"
    sign_capability(document)
    add(9, "unsupported-protocol", "KW-1002", document)

    document = copy.deepcopy(signed_capability("cap-neg-010"))
    document["version"] = "0.2.0"
    sign_capability(document)
    add(10, "version-0-2-0", "KW-1003", document)

    document = copy.deepcopy(signed_capability("cap-neg-011"))
    document["version"] = "1.0.0"
    sign_capability(document)
    add(11, "version-1-0-0", "KW-1003", document)

    # KW-1005: structurally valid, one base64 character of the signature changed.
    document = copy.deepcopy(signed_capability("cap-neg-012"))
    document["signature"]["value"] = _flip_base64(document["signature"]["value"])
    add(12, "tampered-signature", "KW-1005", document)

    # KW-1006: signature bytes valid under the issuer key, but authority.key_id
    # names a key id absent from keys.json.
    document = copy.deepcopy(signed_capability("cap-neg-013"))
    document["authority"]["key_id"] = UNKNOWN_ISSUER_KEY_ID
    sign_capability(document)
    add(13, "unknown-key-id", "KW-1006", document)

    # KW-1010: structurally valid, Ed25519 bytes, algorithm field unsupported.
    document = copy.deepcopy(signed_capability("cap-neg-014"))
    document["signature"]["algorithm"] = "Secp256k1"
    sign_capability(document)
    add(14, "unsupported-algorithm", "KW-1010", document)

    # P1 failures.
    malformed = (
        '{\n'
        '  "protocol": "kw-capability",\n'
        '  "version": "0.1.0",\n'
        '  "envelope_id": "00000000-0000-4000-8000-000000000000"\n'
    )
    cases.append(
        make_case(
            "cap-negative-015",
            "capability",
            "negative/capability-015-malformed-json.json",
            "INVALID",
            "KW-1001",
            text=malformed,
        )
    )
    cases.append(
        make_case(
            "cap-negative-016",
            "capability",
            "negative/capability-016-top-level-array.json",
            "INVALID",
            "KW-1001",
            text="[]\n",
        )
    )

    return cases


# ---------------------------------------------------------------------------
# Negative fixtures - receipt (each violates exactly one pipeline rule)
# ---------------------------------------------------------------------------


def _negative_receipt_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(number: int, slug: str, error: str, document: dict[str, Any]) -> None:
        cases.append(
            make_case(
                "receipt-negative-%03d" % number,
                "receipt",
                "negative/receipt-%03d-%s.json" % (number, slug),
                "INVALID",
                error,
                document=document,
            )
        )

    # KW-1005: tampered executor signature.
    document = sign_receipt(base_receipt("receipt-neg-001", witness_count=2))
    document["signature"]["value"] = _flip_base64(document["signature"]["value"])
    add(1, "tampered-executor-signature", "KW-1005", document)

    # KW-1005: tampered witness signature. The executor is re-signed over the
    # tampered witness value so that P6 reaches the witness verification.
    document = sign_receipt(base_receipt("receipt-neg-002", witness_count=2))
    document["witnesses"][0]["value"] = _flip_base64(document["witnesses"][0]["value"])
    resign_executor(document)
    add(2, "tampered-witness-signature", "KW-1005", document)

    # KW-1002 / KW-1003: structurally valid and correctly signed so the
    # protocol/version steps are reached.
    document = sign_receipt(
        base_receipt(
            "receipt-neg-003",
            witness_count=2,
            protocol="kw-execution-receipt-v2",
        )
    )
    add(3, "unsupported-protocol", "KW-1002", document)

    document = sign_receipt(
        base_receipt("receipt-neg-004", witness_count=2, version="0.2.0")
    )
    add(4, "version-0-2-0", "KW-1003", document)

    document = sign_receipt(
        base_receipt("receipt-neg-005", witness_count=2, version="1.0.0")
    )
    add(5, "version-1-0-0", "KW-1003", document)

    # KW-1006: executor signature valid, one witness key id is unknown.
    document = base_receipt("receipt-neg-006", witness_count=2)
    document["witnesses"][0]["key_id"] = UNKNOWN_WITNESS_KEY_ID
    sign_receipt(
        document,
        witness_signers=[
            private_key(WITNESS_KEY_IDS[0]),
            private_key(WITNESS_KEY_IDS[1]),
        ],
    )
    add(6, "unknown-witness-key-id", "KW-1006", document)

    # KW-1001: pattern-valid but calendar-invalid executed_at (P2b).
    document = sign_receipt(base_receipt("receipt-neg-007", witness_count=2))
    document["execution"]["executed_at"] = "2026-02-30T00:00:00Z"
    sign_receipt(document)
    add(7, "executed-at-calendar-invalid", "KW-1001", document)

    # KW-1001: duplicate causality digest (uniqueItems at P2, re-checked at P2c).
    document = base_receipt("receipt-neg-008", witness_count=2, causality_count=2)
    digests = document["causality"]["parent_event_digests"]
    digests[1] = digests[0]
    sign_receipt(document)
    add(8, "duplicate-parent-event-digests", "KW-1001", document)

    # KW-1001: signature value violates the schema base64 pattern (P2).
    document = sign_receipt(base_receipt("receipt-neg-009", witness_count=2))
    document["signature"]["value"] = "A" * 85 + "!" + "=="
    add(9, "invalid-base64-signature", "KW-1001", document)

    # KW-1011: duplicate witness key id, both signatures by witness-1 so the
    # only violated rule is the P2c uniqueness invariant.
    document = base_receipt("receipt-neg-010", witness_count=2)
    document["witnesses"][1]["key_id"] = document["witnesses"][0]["key_id"]
    sign_receipt(
        document,
        witness_signers=[
            private_key(WITNESS_KEY_IDS[0]),
            private_key(WITNESS_KEY_IDS[0]),
        ],
    )
    add(10, "duplicate-witness-key-id", "KW-1011", document)

    # KW-1010: witness algorithm is not Ed25519 (structurally valid at P2).
    document = base_receipt("receipt-neg-011", witness_count=2)
    document["witnesses"][0]["algorithm"] = "Ed448"
    sign_receipt(
        document,
        witness_signers=[
            private_key(WITNESS_KEY_IDS[0]),
            private_key(WITNESS_KEY_IDS[1]),
        ],
    )
    add(11, "unsupported-witness-algorithm", "KW-1010", document)

    # KW-1006: executor signature valid under the device key, but
    # signature.key_id names a key id absent from keys.json.
    document = base_receipt("receipt-neg-012", witness_count=2)
    document["signature"]["key_id"] = UNKNOWN_EXECUTOR_KEY_ID
    sign_receipt(document)
    add(12, "unknown-executor-key-id", "KW-1006", document)

    return cases


# ---------------------------------------------------------------------------
# Corpus assembly + manifest
# ---------------------------------------------------------------------------


def build_cases() -> list[dict[str, Any]]:
    """Build every fixture case, in manifest order."""
    cases = _positive_cases() + _negative_capability_cases() + _negative_receipt_cases()
    seen_ids: set[str] = set()
    seen_files: set[str] = set()
    for case in cases:
        if case["id"] in seen_ids:
            raise SystemExit("duplicate fixture id %r" % case["id"])
        seen_ids.add(case["id"])
        if case["file"] in seen_files:
            raise SystemExit("duplicate fixture file %r" % case["file"])
        seen_files.add(case["file"])
        if not case["content"].endswith("\n"):
            raise SystemExit(
                "fixture %r content must end with a trailing newline" % case["id"]
            )
    return cases


def render_manifest(cases: list[dict[str, Any]]) -> str:
    entries: list[dict[str, Any]] = []
    for case in cases:
        entry: dict[str, Any] = {
            "id": case["id"],
            "kind": case["kind"],
            "file": case["file"],
            "expected": case["expected"],
        }
        if case["expected"] == "INVALID":
            entry["error"] = case["error"]
        entries.append(entry)
    manifest = {
        "format": MANIFEST_FORMAT,
        "generated_by": MANIFEST_GENERATED_BY,
        "fixtures": entries,
    }
    return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Self-consistency check: the validator must produce the declared outcome
# ---------------------------------------------------------------------------


def self_check(cases: list[dict[str, Any]], keys_document: dict[str, Any]) -> None:
    """Assert validator.py returns exactly the declared outcome for each case."""
    keyring = kw_validator.parse_keys_document(keys_document)
    problems: list[str] = []
    codes_seen: set[str] = set()
    for case in cases:
        raw = case["content"].encode("utf-8")
        result = kw_validator.validate_bytes(raw, case["kind"], keyring)
        if case["expected"] == "VALID":
            if not result.valid:
                problems.append(
                    "%s: expected VALID, got %s (%s)"
                    % (case["id"], result.label(), result.detail)
                )
        else:
            codes_seen.add(case["error"])
            if result.valid:
                problems.append(
                    "%s: expected INVALID %s, got VALID"
                    % (case["id"], case["error"])
                )
            elif result.code != case["error"]:
                problems.append(
                    "%s: expected INVALID %s, got %s (%s)"
                    % (case["id"], case["error"], result.label(), result.detail)
                )
    if problems:
        raise SystemExit(
            "fixture self-consistency check FAILED (nothing written):\n"
            + "\n".join("  - " + problem for problem in problems)
        )
    missing = sorted(kw_validator.VALIDATION_ERROR_CODES - codes_seen)
    print(
        "self-check passed: %d cases match tools/pyvalidator/validator.py"
        % len(cases)
    )
    print(
        "negative codes covered: %s"
        % ", ".join(sorted(codes_seen))
    )
    if missing:
        print(
            "note: no fixture produces %s (P5 canonicalization rejection is "
            "unreachable while P2 excludes non-integer numbers first)"
            % ", ".join(missing)
        )


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


README_TEXT = """# KW contract fixtures (Gate G0)

This directory is a **generated fixture set**. Everything here is produced by
`tools/pyvalidator/generate_fixtures.py`:

* `keys.json` - Ed25519 test-vector keys (`kw-test-keys/1` format);
* `positive/` and `negative/` - pretty-printed JSON envelope fixtures;
* `canonicalization.json` - KW-CJ v1 canonicalization vectors
  (`kw-canonical-vectors/1` format);
* `cases.json` - the fixture manifest (`kw-fixture-manifest/1` format);
* this `README.md`.

Do not edit these files by hand: regeneration overwrites them.

## TEST-ONLY KEY MATERIAL - NOT SECRETS FOR DEPLOYMENT

`keys.json` contains public Ed25519 test vectors. Each seed is derived
deterministically from the public key id:

```
seed_hex = sha256(b"koinoweave-test-key:" + key_id.encode("utf-8")).hexdigest()
```

Deriving the Ed25519 private key from `seed_hex` and signing with it reproduces
every signature in this directory (Ed25519 signatures are deterministic).

These keys are **TEST ONLY - PUBLIC TEST VECTORS, NOT SECRETS FOR DEPLOYMENT**.
They must never be used outside this fixture suite; any production or
deployment use is a key-hygiene defect.

## Regenerate and verify

From the repository root:

```sh
python3 tools/pyvalidator/generate_fixtures.py
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
```

`generate_fixtures.py` re-derives all keys, re-signs every positive fixture and
then asserts - before writing `cases.json` - that
`tools/pyvalidator/validator.py` returns exactly the declared `expected`
outcome and error code for every generated case. The generator is
deterministic: running it twice produces byte-identical files.

The canonicalization vectors can also be regenerated and inspected on their
own:

```sh
python3 tools/pyvalidator/canonical_vectors.py
```

## Fixture manifest format (`kw-fixture-manifest/1`)

```json
{
  "format": "kw-fixture-manifest/1",
  "generated_by": "tools/pyvalidator/generate_fixtures.py",
  "fixtures": [
    {
      "id": "cap-positive-001",
      "kind": "capability",
      "file": "positive/capability-001-minimal.json",
      "expected": "VALID"
    },
    {
      "id": "cap-negative-001",
      "kind": "capability",
      "file": "negative/capability-001-missing-authority.json",
      "expected": "INVALID",
      "error": "KW-1001"
    }
  ]
}
```

* `kind` is `capability` (KW-001) or `receipt` (KW-002).
* `expected` is `VALID` or `INVALID`; `error` is present iff `INVALID` and is
  one of the KW-1xxx validation codes.
* `file` is relative to this directory.
* Fixture files are pretty-printed JSON; validators canonicalize before
  signature verification. Negative fixtures may contain malformed JSON (still
  a `.json` file); P1 must yield `KW-1001` for those.

## Validation pipeline (KW-VALIDATION v1)

First failure wins; the expected error code names exactly one violated rule:

| Step | Check | Error |
| ---- | ----- | ----- |
| P1 | UTF-8 JSON parses into one top-level object | `KW-1001` |
| P2 | JSON Schema 2020-12 structural validation | `KW-1001` |
| P2b | Calendar-valid `...Z` RFC 3339 timestamps | `KW-1001` |
| P2c | Unique witness `key_id` (`KW-1011`), unique causality digests (`KW-1001`), `Ed25519` algorithm (`KW-1010`) | `KW-1011` / `KW-1001` / `KW-1010` |
| P3 | `protocol` equals the expected identifier | `KW-1002` |
| P4 | `version` is inside `0.1.<n>` | `KW-1003` |
| P5 | KW-CJ canonicalization of the signing payload succeeds | `KW-1004` |
| P6 | Ed25519 verification; unknown `key_id` / bad signature | `KW-1006` / `KW-1005` |

The suite does not decide trust (issuer authorization, revocations, policy
acceptance, local time confidence, replay state); those are kernel checks with
separate fixtures.

## Canonicalization vectors (`kw-canonical-vectors/1`)

`canonicalization.json` holds vectors of the form:

```json
{
  "id": "canonical-001",
  "value": {},
  "canonical": "{}",
  "canonical_sha256": "sha256:<64 lowercase hex>"
}
```

`canonical` is the exact KW-CJ v1 UTF-8 string for `value`; `canonical_sha256`
is the SHA-256 over the UTF-8 bytes of `canonical` (the human-readable
`sha256:` prefix is not hashed). Every implementation must produce
byte-identical `canonical` output and the same `canonical_sha256` for every
vector.

## What the fixture suite does not prove

Agreement on these fixtures proves parser/canonicalizer/signature-verifier
compatibility for the covered shapes. It does not prove security, trust policy
correctness, resistance to side-channel attacks, or production key hygiene.
"""


def write_fixtures(cases: list[dict[str, Any]], keys_document: dict[str, Any]) -> None:
    """Write the complete fixture set, replacing the generated subtrees."""
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    for subdirectory in ("positive", "negative"):
        target = FIXTURES_DIR / subdirectory
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()
        target.mkdir()
    _write_text(
        FIXTURES_DIR / "keys.json",
        json.dumps(keys_document, indent=2, ensure_ascii=False) + "\n",
    )
    for case in cases:
        _write_text(FIXTURES_DIR / case["file"], case["content"])
    _write_text(FIXTURES_DIR / "canonicalization.json", canonical_vectors.render())
    _write_text(FIXTURES_DIR / "README.md", README_TEXT)
    _write_text(FIXTURES_DIR / "cases.json", render_manifest(cases))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _summary(cases: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for kind in kw_validator.KINDS:
        positive = sum(
            1 for case in cases if case["kind"] == kind and case["expected"] == "VALID"
        )
        negative = sum(
            1 for case in cases if case["kind"] == kind and case["expected"] == "INVALID"
        )
        parts.append("%s %d (positive %d, negative %d)" % (kind, positive + negative, positive, negative))
    return "; ".join(parts)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print(
            "usage: python3 tools/pyvalidator/generate_fixtures.py",
            file=sys.stderr,
        )
        return 2

    keys_document = build_keys_document()
    cases = build_cases()

    # Build (and thereby self-check) the canonicalization vectors before any
    # file is touched.
    canonical_document = canonical_vectors.build_document()

    # Fail loudly, before writing the manifest, if the validator disagrees.
    self_check(cases, keys_document)

    write_fixtures(cases, keys_document)
    print(
        "wrote %d fixtures + %d canonical vectors to %s"
        % (len(cases), len(canonical_document["vectors"]), FIXTURES_DIR)
    )
    print("cases: %s" % _summary(cases))
    print(
        "canonicalization format: %s; fixture manifest format: %s"
        % (CANONICAL_FORMAT, MANIFEST_FORMAT)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
