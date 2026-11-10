#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""KW-VALIDATION v1 - independent Python validator (Gate G0).

Normative sources:

* ``docs/protocols/validation.md`` - pipeline order and fixture manifest format;
* ``docs/protocols/canonical-encoding.md`` - KW-CJ v1 signing payloads;
* ``docs/protocols/error-codes.md`` - the KW-1xxx validation codes;
* ``specs/kw001-capability/schema.json`` and
  ``specs/kw002-receipt/schema.json`` - JSON Schema 2020-12 structure.

The pipeline is evaluated in this exact order, first failure wins:

===== ========================================================= ==================
Step  Check                                                     Error code
===== ========================================================= ==================
P1    UTF-8 JSON parses into one value; top level is an object  KW-1001
P2    JSON Schema structural validation                         KW-1001
P2b   Calendar-valid ``...Z`` RFC 3339 UTC timestamps           KW-1001
P2c   Unique witness key_id (KW-1011), unique causality digests  KW-1011 / KW-1001
      (KW-1001), signature/witness algorithm is Ed25519        / KW-1010
P3    ``protocol`` equals the expected identifier               KW-1002
P4    ``version`` is ``0.1.<n>``                                KW-1003
P5    KW-CJ canonicalization of the signing payload succeeds    KW-1004
P6    Ed25519 signature verification                            KW-1005 / KW-1006
===== ========================================================= ==================

The validator deliberately does **not** decide trust (issuer authorization,
revocations, policy acceptance, local time confidence, replay state). Those
are kernel checks against a local trust store.

Key material comes from a ``keys.json`` document in the ``kw-test-keys/1``
format. Key lookup is by ``key_id`` only; role is informational.

Usage::

    python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
    python3 tools/pyvalidator/validator.py --case path/to/doc.json \\
        --kind capability --keys fixtures/contract/keys.json
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# The canonicalizer sits next to this file; running this module as a script puts
# that directory first on sys.path, but keep the import robust when imported.
_PYVALIDATOR_DIR = Path(__file__).resolve().parent
if str(_PYVALIDATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_PYVALIDATOR_DIR))

import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import kwcj

__all__ = [
    "KINDS",
    "KW_CANONICALIZATION_FAILED",
    "KW_DUPLICATE_WITNESS_KEY",
    "KW_SCHEMA_INVALID",
    "KW_SIGNATURE_INVALID",
    "KW_SIGNATURE_KEY_UNKNOWN",
    "KW_UNSUPPORTED_PROTOCOL",
    "KW_UNSUPPORTED_SIGNATURE_ALGORITHM",
    "KW_UNSUPPORTED_VERSION",
    "KeyMaterialError",
    "ManifestError",
    "ValidationResult",
    "main",
    "parse_keys_document",
    "validate_bytes",
    "validate_file",
    "validate_value",
]

# ---------------------------------------------------------------------------
# Error codes (validation subset only: KW-1xxx)
# ---------------------------------------------------------------------------

KW_SCHEMA_INVALID = "KW-1001"
KW_UNSUPPORTED_PROTOCOL = "KW-1002"
KW_UNSUPPORTED_VERSION = "KW-1003"
KW_CANONICALIZATION_FAILED = "KW-1004"
KW_SIGNATURE_INVALID = "KW-1005"
KW_SIGNATURE_KEY_UNKNOWN = "KW-1006"
KW_UNSUPPORTED_SIGNATURE_ALGORITHM = "KW-1010"
KW_DUPLICATE_WITNESS_KEY = "KW-1011"

VALIDATION_ERROR_CODES = frozenset(
    {
        KW_SCHEMA_INVALID,
        KW_UNSUPPORTED_PROTOCOL,
        KW_UNSUPPORTED_VERSION,
        KW_CANONICALIZATION_FAILED,
        KW_SIGNATURE_INVALID,
        KW_SIGNATURE_KEY_UNKNOWN,
        KW_UNSUPPORTED_SIGNATURE_ALGORITHM,
        KW_DUPLICATE_WITNESS_KEY,
    }
)

# ---------------------------------------------------------------------------
# Contract constants
# ---------------------------------------------------------------------------

REPO_ROOT = _PYVALIDATOR_DIR.parents[1]

KINDS = ("capability", "receipt")

SCHEMA_FILES = {
    "capability": REPO_ROOT / "specs" / "kw001-capability" / "schema.json",
    "receipt": REPO_ROOT / "specs" / "kw002-receipt" / "schema.json",
}

EXPECTED_PROTOCOLS = {
    "capability": "kw-capability",
    "receipt": "kw-execution-receipt",
}

# P2b: every timestamp field in both artifacts. The schema pattern only checks
# shape; these are the values that must also be calendar-real.
TIMESTAMP_FIELDS = {
    "capability": (
        ("constraints", "not_before"),
        ("constraints", "expires_at"),
    ),
    "receipt": (("execution", "executed_at"),),
}

# P4: this validator generation accepts exactly 0.1.<n>.
SUPPORTED_VERSION_RE = re.compile(r"^0\.1\.[0-9]+$")

# P2b: RFC 3339 UTC only; up to 9 fractional digits; literal trailing Z.
TIMESTAMP_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(\.[0-9]{1,9})?Z$"
)

MANIFEST_FORMAT = "kw-fixture-manifest/1"
KEYS_FORMAT = "kw-test-keys/1"


class KeyMaterialError(RuntimeError):
    """The keys document is missing, malformed, or internally inconsistent."""


class ManifestError(RuntimeError):
    """The fixture manifest is missing or violates the manifest contract."""


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of the KW-VALIDATION v1 pipeline for one document."""

    valid: bool
    code: str | None = None
    detail: str = ""

    def label(self) -> str:
        """``VALID`` or ``INVALID <code>``."""
        if self.valid:
            return "VALID"
        return "INVALID %s" % self.code


def _invalid(code: str, detail: str) -> ValidationResult:
    return ValidationResult(False, code, detail)


# ---------------------------------------------------------------------------
# Schema loading (only the two normative schema files, never a copy)
# ---------------------------------------------------------------------------

_SCHEMA_VALIDATORS: dict[str, jsonschema.Draft202012Validator] = {}


def _schema_validator(kind: str) -> jsonschema.Draft202012Validator:
    if kind not in SCHEMA_FILES:
        raise ValueError("unknown fixture kind %r (expected one of %r)" % (kind, KINDS))
    cached = _SCHEMA_VALIDATORS.get(kind)
    if cached is not None:
        return cached
    path = SCHEMA_FILES[kind]
    schema = json.loads(path.read_text(encoding="utf-8"))
    # Format checking is intentionally left disabled: the schemas use explicit
    # patterns for timestamps and envelope ids (validation.md).
    validator = jsonschema.Draft202012Validator(schema)
    _SCHEMA_VALIDATORS[kind] = validator
    return validator


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------


def _decode_hex(value: Any, field: str, key_id: str) -> bytes:
    if not isinstance(value, str):
        raise KeyMaterialError(
            "key %r: %s must be a hex string" % (key_id, field)
        )
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise KeyMaterialError(
            "key %r: %s is not valid hex: %s" % (key_id, field, exc)
        ) from exc


def parse_keys_document(document: Any) -> dict[str, Ed25519PublicKey]:
    """Parse a ``kw-test-keys/1`` document into ``key_id -> public key``.

    ``seed_hex`` and ``public_key_hex`` are both accepted; when both are present
    the seed must derive exactly the declared public key (fail loudly otherwise,
    as a fixture-generation bug rather than a validation decision).
    """
    if not isinstance(document, dict):
        raise KeyMaterialError("keys document must be a JSON object")
    if document.get("format") != KEYS_FORMAT:
        raise KeyMaterialError(
            "keys document format must be %r, got %r"
            % (KEYS_FORMAT, document.get("format"))
        )
    entries = document.get("keys")
    if not isinstance(entries, list):
        raise KeyMaterialError("keys document must contain a 'keys' array")
    keys: dict[str, Ed25519PublicKey] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise KeyMaterialError("keys[%d] must be an object" % index)
        key_id = entry.get("key_id")
        if not isinstance(key_id, str) or not key_id:
            raise KeyMaterialError("keys[%d].key_id must be a non-empty string" % index)
        if key_id in keys:
            raise KeyMaterialError("keys document declares key_id %r twice" % key_id)
        public_key: Ed25519PublicKey | None = None
        raw_public: bytes | None = None
        if entry.get("public_key_hex") is not None:
            raw_public = _decode_hex(entry["public_key_hex"], "public_key_hex", key_id)
            if len(raw_public) != 32:
                raise KeyMaterialError(
                    "key %r: public_key_hex must be 32 bytes, got %d"
                    % (key_id, len(raw_public))
                )
            try:
                public_key = Ed25519PublicKey.from_public_bytes(raw_public)
            except ValueError as exc:
                raise KeyMaterialError(
                    "key %r: public_key_hex is not a valid Ed25519 public key: %s"
                    % (key_id, exc)
                ) from exc
        if entry.get("seed_hex") is not None:
            raw_seed = _decode_hex(entry["seed_hex"], "seed_hex", key_id)
            if len(raw_seed) != 32:
                raise KeyMaterialError(
                    "key %r: seed_hex must be 32 bytes, got %d"
                    % (key_id, len(raw_seed))
                )
            derived = Ed25519PrivateKey.from_private_bytes(raw_seed).public_key()
            derived_raw = derived.public_bytes(Encoding.Raw, PublicFormat.Raw)
            if raw_public is not None and derived_raw != raw_public:
                raise KeyMaterialError(
                    "key %r: seed_hex does not derive the declared "
                    "public_key_hex" % key_id
                )
            public_key = derived
        if public_key is None:
            raise KeyMaterialError(
                "key %r: one of seed_hex or public_key_hex is required" % key_id
            )
        keys[key_id] = public_key
    if not keys:
        raise KeyMaterialError("keys document contains no usable keys")
    return keys


def load_keys(path: str | Path) -> dict[str, Ed25519PublicKey]:
    """Load and parse a keys JSON file."""
    file_path = Path(path)
    try:
        document = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise KeyMaterialError("cannot read keys file %s: %s" % (file_path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise KeyMaterialError("keys file %s is not valid JSON: %s" % (file_path, exc)) from exc
    return parse_keys_document(document)


# ---------------------------------------------------------------------------
# Pipeline steps
# ---------------------------------------------------------------------------


def _first_schema_error(errors: list[jsonschema.ValidationError]) -> jsonschema.ValidationError:
    """Pick a deterministic representative schema error."""

    def sort_key(error: jsonschema.ValidationError) -> tuple[str, str]:
        path = "/".join(str(part) for part in error.absolute_path)
        return (path, error.message)

    return min(errors, key=sort_key)


def _schema_path(error: jsonschema.ValidationError) -> str:
    parts = ["$"] + [str(part) for part in error.absolute_path]
    return ".".join(parts)


def _lookup(document: dict[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = document
    for member in path:
        if not isinstance(value, dict) or member not in value:
            return None
        value = value[member]
    return value


def is_calendar_valid_timestamp(value: str) -> bool:
    """P2b: true iff ``value`` is a calendar-real RFC 3339 UTC timestamp.

    Shape is enforced by the schema pattern; this additionally rejects dates
    such as ``2026-02-30T00:00:00Z`` and out-of-range clock fields. Up to nine
    fractional digits are accepted. Leap seconds (``:60``) are rejected because
    they cannot be represented as a calendar time; no protocol fixture uses one.
    """
    match = TIMESTAMP_RE.fullmatch(value)
    if match is None:
        return False
    groups = match.groups()
    year, month, day, hour, minute, second = (int(part) for part in groups[:6])
    try:
        datetime.datetime(year, month, day, hour, minute, second)
    except ValueError:
        return False
    return True


def _verify_signature(
    keys: dict[str, Ed25519PublicKey],
    key_id: Any,
    payload: bytes,
    signature_b64: Any,
    label: str,
) -> ValidationResult | None:
    """P6 for one signature. Returns an invalid result, or None on success."""
    public_key = keys.get(key_id) if isinstance(key_id, str) else None
    if public_key is None:
        return _invalid(
            KW_SIGNATURE_KEY_UNKNOWN,
            "P6: %s: key_id %r is not present in the key material"
            % (label, key_id),
        )
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        return _invalid(
            KW_SIGNATURE_INVALID,
            "P6: %s: signature value is not valid base64: %s" % (label, exc),
        )
    if len(signature) != 64:
        return _invalid(
            KW_SIGNATURE_INVALID,
            "P6: %s: Ed25519 signature must be 64 bytes, got %d"
            % (label, len(signature)),
        )
    try:
        public_key.verify(signature, payload)
    except InvalidSignature:
        return _invalid(
            KW_SIGNATURE_INVALID,
            "P6: %s: Ed25519 signature does not verify over the KW-CJ v1 "
            "signing payload" % label,
        )
    return None


def validate_value(
    document: Any,
    kind: str,
    keys: dict[str, Ed25519PublicKey],
) -> ValidationResult:
    """Run P1 (tail: top-level shape) through P6 on an already-parsed value."""
    if kind not in KINDS:
        raise ValueError("unknown fixture kind %r (expected one of %r)" % (kind, KINDS))

    # ---- P1: single top-level object -------------------------------------
    if not isinstance(document, dict):
        return _invalid(
            KW_SCHEMA_INVALID,
            "P1: top-level JSON value must be an object, got %s"
            % type(document).__name__,
        )

    # ---- P2: JSON Schema 2020-12 -----------------------------------------
    validator = _schema_validator(kind)
    schema_errors = list(validator.iter_errors(document))
    if schema_errors:
        error = _first_schema_error(schema_errors)
        return _invalid(
            KW_SCHEMA_INVALID,
            "P2: schema violation at %s: %s"
            % (_schema_path(error), error.message),
        )

    # ---- P2b: calendar-valid timestamps ----------------------------------
    for field_path in TIMESTAMP_FIELDS[kind]:
        value = _lookup(document, field_path)
        if not isinstance(value, str) or not is_calendar_valid_timestamp(value):
            return _invalid(
                KW_SCHEMA_INVALID,
                "P2b: %s is not a calendar-valid RFC 3339 UTC timestamp: %r"
                % (".".join(field_path), value),
            )

    # ---- P2c: semantic invariants ----------------------------------------
    witnesses: list[Any] = []
    if kind == "receipt":
        witnesses = document["witnesses"]
        seen_witness_key_ids: set[str] = set()
        for index, witness in enumerate(witnesses):
            witness_key_id = witness["key_id"]
            if witness_key_id in seen_witness_key_ids:
                return _invalid(
                    KW_DUPLICATE_WITNESS_KEY,
                    "P2c: witnesses[%d].key_id %r duplicates an earlier "
                    "witness key_id" % (index, witness_key_id),
                )
            seen_witness_key_ids.add(witness_key_id)
        parent_digests = document["causality"]["parent_event_digests"]
        seen_parent_digests: set[str] = set()
        for index, parent_digest in enumerate(parent_digests):
            if parent_digest in seen_parent_digests:
                return _invalid(
                    KW_SCHEMA_INVALID,
                    "P2c: causality.parent_event_digests[%d] %r duplicates an "
                    "earlier digest" % (index, parent_digest),
                )
            seen_parent_digests.add(parent_digest)

    algorithm_fields: list[tuple[str, Any]] = [
        ("signature.algorithm", document["signature"]["algorithm"])
    ]
    for index, witness in enumerate(witnesses):
        algorithm_fields.append(
            ("witnesses[%d].algorithm" % index, witness["algorithm"])
        )
    for field_name, algorithm in algorithm_fields:
        if algorithm != "Ed25519":
            return _invalid(
                KW_UNSUPPORTED_SIGNATURE_ALGORITHM,
                "P2c: %s is %r; only 'Ed25519' is supported"
                % (field_name, algorithm),
            )

    # ---- P3: expected protocol identifier --------------------------------
    expected_protocol = EXPECTED_PROTOCOLS[kind]
    protocol = document["protocol"]
    if protocol != expected_protocol:
        return _invalid(
            KW_UNSUPPORTED_PROTOCOL,
            "P3: protocol %r is not the expected identifier %r"
            % (protocol, expected_protocol),
        )

    # ---- P4: supported version generation --------------------------------
    version = document["version"]
    if not SUPPORTED_VERSION_RE.fullmatch(version):
        return _invalid(
            KW_UNSUPPORTED_VERSION,
            "P4: version %r is outside the supported 0.1.<n> generation"
            % (version,),
        )

    # ---- P5: KW-CJ canonicalization of the signing payload ---------------
    try:
        if kind == "capability":
            capability_payload = kwcj.capability_signing_payload(document)
        else:
            executor_payload = kwcj.receipt_executor_signing_payload(document)
            witness_payload = kwcj.receipt_witness_signing_payload(document)
    except kwcj.CanonicalizationError as exc:
        return _invalid(
            KW_CANONICALIZATION_FAILED,
            "P5: KW-CJ canonicalization rejected the signing payload: %s" % exc,
        )
    except (KeyError, TypeError) as exc:  # defensive; P2 guarantees the shape
        return _invalid(
            KW_CANONICALIZATION_FAILED,
            "P5: malformed signing payload: %s" % exc,
        )

    # ---- P6: signature verification --------------------------------------
    if kind == "capability":
        failure = _verify_signature(
            keys,
            document["authority"]["key_id"],
            capability_payload,
            document["signature"]["value"],
            "capability signature",
        )
        if failure is not None:
            return failure
    else:
        failure = _verify_signature(
            keys,
            document["signature"]["key_id"],
            executor_payload,
            document["signature"]["value"],
            "receipt executor signature",
        )
        if failure is not None:
            return failure
        for index, witness in enumerate(witnesses):
            failure = _verify_signature(
                keys,
                witness["key_id"],
                witness_payload,
                witness["value"],
                "receipt witness[%d] signature" % index,
            )
            if failure is not None:
                return failure

    return ValidationResult(True)


def validate_bytes(
    raw: bytes,
    kind: str,
    keys: dict[str, Ed25519PublicKey],
) -> ValidationResult:
    """Run the full P1-P6 pipeline over raw document bytes."""
    # ---- P1: UTF-8 decode + JSON parse -----------------------------------
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return _invalid(
            KW_SCHEMA_INVALID,
            "P1: document is not valid UTF-8: %s" % exc,
        )
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        return _invalid(
            KW_SCHEMA_INVALID,
            "P1: malformed JSON: %s (line %d column %d)"
            % (exc.msg, exc.lineno, exc.colno),
        )
    return validate_value(document, kind, keys)


def validate_file(
    path: str | Path,
    kind: str,
    keys: dict[str, Ed25519PublicKey],
) -> ValidationResult:
    """Read a fixture file and run the full pipeline on its bytes."""
    raw = Path(path).read_bytes()
    return validate_bytes(raw, kind, keys)


# ---------------------------------------------------------------------------
# Fixture manifest runner
# ---------------------------------------------------------------------------


def _load_manifest(fixtures_dir: Path) -> list[dict[str, Any]]:
    manifest_path = fixtures_dir / "cases.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ManifestError("cannot read fixture manifest %s: %s" % (manifest_path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise ManifestError("fixture manifest %s is not valid JSON: %s" % (manifest_path, exc)) from exc
    if not isinstance(manifest, dict):
        raise ManifestError("fixture manifest must be a JSON object")
    if manifest.get("format") != MANIFEST_FORMAT:
        raise ManifestError(
            "fixture manifest format must be %r, got %r"
            % (MANIFEST_FORMAT, manifest.get("format"))
        )
    if manifest.get("generated_by") != "tools/pyvalidator/generate_fixtures.py":
        raise ManifestError(
            "fixture manifest generated_by is %r, expected "
            "'tools/pyvalidator/generate_fixtures.py'"
            % (manifest.get("generated_by"),)
        )
    entries = manifest.get("fixtures")
    if not isinstance(entries, list) or not entries:
        raise ManifestError("fixture manifest must contain a non-empty 'fixtures' array")
    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_files: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ManifestError("fixtures[%d] must be an object" % index)
        case_id = entry.get("id")
        kind = entry.get("kind")
        filename = entry.get("file")
        expected = entry.get("expected")
        if not isinstance(case_id, str) or not case_id:
            raise ManifestError("fixtures[%d].id must be a non-empty string" % index)
        if case_id in seen_ids:
            raise ManifestError("duplicate fixture id %r" % case_id)
        seen_ids.add(case_id)
        if kind not in KINDS:
            raise ManifestError(
                "fixture %r: kind must be one of %r, got %r" % (case_id, KINDS, kind)
            )
        if not isinstance(filename, str) or not filename:
            raise ManifestError("fixture %r: file must be a non-empty string" % case_id)
        if filename in seen_files:
            raise ManifestError("duplicate fixture file %r" % filename)
        seen_files.add(filename)
        if expected not in ("VALID", "INVALID"):
            raise ManifestError(
                "fixture %r: expected must be 'VALID' or 'INVALID', got %r"
                % (case_id, expected)
            )
        error = entry.get("error")
        if expected == "VALID":
            if "error" in entry:
                raise ManifestError(
                    "fixture %r: 'error' must be absent when expected is VALID"
                    % case_id
                )
        else:
            if error not in VALIDATION_ERROR_CODES:
                raise ManifestError(
                    "fixture %r: expected INVALID with error from the validation "
                    "subset %r, got %r"
                    % (case_id, sorted(VALIDATION_ERROR_CODES), error)
                )
        validated.append(
            {
                "id": case_id,
                "kind": kind,
                "file": filename,
                "expected": expected,
                "error": error,
            }
        )
    return validated


def _fixture_path(fixtures_dir: Path, filename: str) -> Path:
    candidate = (fixtures_dir / filename).resolve()
    try:
        candidate.relative_to(fixtures_dir)
    except ValueError as exc:
        raise ManifestError(
            "fixture file %r escapes the fixtures directory" % filename
        ) from exc
    return candidate


def run_fixtures(
    fixtures_dir: str | Path,
    keys_path: str | Path | None = None,
) -> int:
    """Validate every manifest case. Returns a process exit code."""
    directory = Path(fixtures_dir).resolve()
    if not directory.is_dir():
        print("error: fixtures directory does not exist: %s" % directory, file=sys.stderr)
        return 2
    entries = _load_manifest(directory)
    key_file = Path(keys_path) if keys_path is not None else directory / "keys.json"
    try:
        keys = load_keys(key_file)
    except KeyMaterialError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    total = 0
    passed = 0
    failed = 0
    failures: list[str] = []
    by_kind: dict[str, dict[str, int]] = {
        kind: {"positive": 0, "negative": 0} for kind in KINDS
    }

    for entry in entries:
        total += 1
        case_id = entry["id"]
        path = _fixture_path(directory, entry["file"])
        try:
            result = validate_file(path, entry["kind"], keys)
        except OSError as exc:
            print("error: cannot read fixture %r (%s): %s" % (case_id, path, exc), file=sys.stderr)
            return 2
        expected_valid = entry["expected"] == "VALID"
        bucket = "positive" if expected_valid else "negative"
        by_kind[entry["kind"]][bucket] += 1
        if expected_valid:
            expected_label = "VALID"
            matched = result.valid
        else:
            expected_label = "INVALID %s" % entry["error"]
            matched = (not result.valid) and result.code == entry["error"]
        if matched:
            passed += 1
            print("PASS %s" % case_id)
        else:
            failed += 1
            print(
                "FAIL %s expected=%s got=%s"
                % (case_id, expected_label, result.label())
            )
            if result.detail:
                print("    detail: %s" % result.detail)
            failures.append(case_id)

    print()
    kind_summary = "; ".join(
        "%s %d (positive %d, negative %d)"
        % (
            kind,
            by_kind[kind]["positive"] + by_kind[kind]["negative"],
            by_kind[kind]["positive"],
            by_kind[kind]["negative"],
        )
        for kind in KINDS
    )
    print("SUMMARY: %d cases | %d passed | %d failed" % (total, passed, failed))
    print("SUMMARY BY KIND: %s" % kind_summary)
    if failures:
        print("FAILED CASES: %s" % ", ".join(failures))
        return 1
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="KW-VALIDATION v1 independent Python validator (Gate G0).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--fixtures",
        type=Path,
        metavar="DIR",
        help="fixtures/contract directory: validates every case in cases.json",
    )
    mode.add_argument(
        "--case",
        type=Path,
        metavar="FILE",
        help="validate one ad-hoc JSON document",
    )
    parser.add_argument(
        "--kind",
        choices=KINDS,
        help="artifact kind for --case",
    )
    parser.add_argument(
        "--keys",
        type=Path,
        metavar="FILE",
        help="keys.json path (defaults to <fixtures>/keys.json for --fixtures)",
    )
    args = parser.parse_args(argv)

    try:
        if args.fixtures is not None:
            return run_fixtures(args.fixtures, args.keys)
    except ManifestError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if args.kind is None or args.keys is None:
        parser.error("--case requires --kind and --keys")

    try:
        keys = load_keys(args.keys)
    except KeyMaterialError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    try:
        result = validate_file(args.case, args.kind, keys)
    except OSError as exc:
        print("error: cannot read fixture %s: %s" % (args.case, exc), file=sys.stderr)
        return 2
    print(result.label())
    if result.detail:
        print("detail: %s" % result.detail)
    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
