#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Generate the 0.2 contract corpus (fixtures/contract-0.2).

Every expected outcome below is written by hand from docs/protocols/validation-0.2.md. The
validator is run over the finished corpus and any disagreement stops the generator before
a file is written to the destination.

Usage: python3 tools/pyvalidator_v2/generate_corpus.py --out DIR [--force] [--slh-cache DIR]
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import artifacts
import crypto
import encoding
import identity as kw004
import ledger
import recovery
import validator
from corpus_tools import (
    ALL_PURPOSES, Edit, KeyRing, Rec, Records, binding, block, capability, carrier, checkpoint, clone,
    digest, key_object, pretty, receipt, sign_document, stream, uuid4, wr_key,
)
from crypto import ED25519, P384, SLH, SecretKey
from encoding import b64decode, b64encode

REPOSITORY = Path(__file__).resolve().parents[2]
FROZEN = (REPOSITORY / "fixtures" / "contract", REPOSITORY / "fixtures" / "weave-record")
PREFIX = {"capability": "cap2", "receipt": "rcp2", "ledger-checkpoint": "chk2", "interop-key-binding": "bnd2",
          "identity-records": "idr2", "receipt-bundle": "bun2"}
TIME = "2026-11-07T00:00:00Z"
PASSPHRASE = "TEST ONLY correct horse"

BAD_TIMESTAMPS = {
    "offset": "2026-11-07T00:00:00+00:00", "lowercase-z": "2026-11-07T00:00:00z",
    "lowercase-t": "2026-11-07t00:00:00Z", "ten-fraction-digits": "2026-11-07T00:00:00.0123456789Z",
    "empty-fraction": "2026-11-07T00:00:00.Z", "second-60": "2026-06-30T23:59:60Z",
    "30-february": "2026-02-30T00:00:00Z", "29-february-1900": "1900-02-29T00:00:00Z",
    "month-13": "2026-13-01T00:00:00Z", "day-0": "2026-11-00T00:00:00Z", "hour-24": "2026-11-07T24:00:00Z",
    "year-0000": "0000-01-01T00:00:00Z", "trailing-newline": TIME + "\n", "no-zone": "2026-11-07T00:00:00",
}


class Corpus:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.fixtures: list[dict[str, Any]] = []
        self.key_states: list[dict[str, Any]] = []
        self.recovery: list[dict[str, Any]] = []
        self.sidecar: list[dict[str, Any]] = []
        self.counters: dict[str, int] = {}

    def put(self, name: str, content: Any) -> str:
        data = content if isinstance(content, bytes) else pretty(content)
        assert self.files.setdefault(name, data) == data, name
        return name

    def number(self, group: str) -> int:
        self.counters[group] = self.counters.get(group, 0) + 1
        return self.counters[group]

    def add(self, kind: str, slug: str, content: Any, identities: list[str], error: str | None = None,
            forbid: list[str] | None = None, usage: str = "New", **outcome: Any) -> None:
        """``content``: a document, raw bytes, or the name of a file already present."""
        expected = "STATE" if "state" in outcome else ("INVALID" if error else "VALID")
        sort = {"STATE": "state", "INVALID": "negative", "VALID": "positive"}[expected]
        name = "%s-%s-%03d-%s" % (PREFIX[kind], sort, self.number(kind + sort), slug)
        path = content if isinstance(content, str) else self.put("%s/%s/%s.json" % (kind, sort, name), content)
        entry = {"id": name, "kind": kind, "file": path, "identities": identities, "forbid": forbid or [],
                 "usage": usage, "expected": expected}
        if error:
            entry["error"] = error
        keys = outcome.pop("keys", None)
        if keys is not None:
            self.key_states.append({"id": name, "keys": keys})
        entry.update(outcome)
        self.fixtures.append(entry)


def deep(depth: int) -> list[Any]:
    """An array that contains itself down to ``depth`` containers."""
    value: list[Any] = []
    for _ in range(depth - 1):
        value = [value]
    return value


def setter(*path: Any, value: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        for step in path[:-1]:
            document = document[step]
        document[path[-1]] = value
    return edit


def remover(*path: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        for step in path[:-1]:
            document = document[step]
        del document[path[-1]]
    return edit


def with_value(document: dict[str, Any], change: Any) -> dict[str, Any]:
    """Copy with another signature value; ``change`` maps bytes to bytes or text to text."""
    result = clone(document)
    result["signature"]["value"] = change(result["signature"]["value"])
    return result


def on_bytes(change: Any) -> Any:
    return lambda text: b64encode(change(b64decode(text)))


def flip(data: bytes, position: int) -> bytes:
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


class Builder:
    def __init__(self, cache: Path | None) -> None:
        self.corpus = Corpus()
        self.ring = KeyRing(cache)
        self.records = Records(self.ring)
        r = self.records
        self.issuer_a = r.genesis("issuer-a", P384)
        self.issuer_b = r.genesis("issuer-b", ED25519)
        self.device_e = r.genesis("device-e", P384)
        self.device_f = r.genesis("device-f", ED25519)
        self.witness_x = r.genesis("witness-x", P384)
        self.rotated_0 = r.genesis("rotated", ED25519)
        self.rotated_1 = r.rotate(self.rotated_0, "rotated/key-1", P384)
        self.limited = r.genesis("limited", ED25519, purposes=["identity-control"])
        self.forked_0 = r.genesis("forked", ED25519)
        self.forked_a = r.rotate(self.forked_0, "forked/key-1a", ED25519)
        self.forked_b = r.rotate(self.forked_0, "forked/key-1b", P384)
        self.stranger = r.genesis("stranger", ED25519)
        self.world = {
            name: self.corpus.put("identities/%s.json" % name, carrier(*records)) for name, records in {
                "issuer-a": [self.issuer_a], "issuer-b": [self.issuer_b], "device-e": [self.device_e],
                "device-f": [self.device_f], "witness-x": [self.witness_x],
                "rotated": [self.rotated_0, self.rotated_1], "limited": [self.limited],
                "forked": [self.forked_0, self.forked_a, self.forked_b]}.items()}

    def ids(self, *names: str) -> list[str]:
        return [self.world[name] for name in names]

    # --- artifacts: checks every kind shares -------------------------------------------------

    def make(self, kind: str, signer: Rec, label: str, edit: Edit | None = None) -> dict[str, Any]:
        """One plain artifact; ``edit`` runs before anything is signed."""
        if kind == "capability":
            return capability(signer, label, edit)
        if kind == "receipt":
            return receipt(signer, [], label, edit)
        if kind == "ledger-checkpoint":
            return checkpoint(signer, label, edit)
        return binding(signer, edit_proved=edit)

    def common(self, kind: str) -> None:
        add = self.corpus.add
        purpose = artifacts.PURPOSE[kind]
        other = "receipt-witness" if kind != "receipt" else "capability-issue"
        a, b = self.issuer_a, self.issuer_b
        known = self.ids("issuer-a", "issuer-b", "limited", "rotated", "forked")

        def bad(slug: str, code: str, content: Any, **options: Any) -> None:
            add(kind, slug, content, known, code, **options)

        def edited(slug: str, code: str, edit: Edit, signer: Rec = b) -> None:
            bad(slug, code, self.make(kind, signer, kind, edit))

        base_a, base_b = self.make(kind, a, kind), self.make(kind, b, kind)
        add(kind, "p384", base_a, known)
        add(kind, "ed25519", base_b, known)
        add(kind, "after-rotate", self.make(kind, self.rotated_1, kind), known)
        add(kind, "retired-epoch", self.make(kind, self.rotated_0, kind), known)
        add(kind, "fork-branch-a", self.make(kind, self.forked_a, kind), known)
        add(kind, "fork-branch-b", self.make(kind, self.forked_b, kind), known)
        add(kind, "usage-history", base_b, known, usage="History")
        add(kind, "other-suite-forbidden", base_a, known, forbid=[ED25519])

        # P1
        bad("empty", "KW-1001", b"")
        bad("top-level-array", "KW-1001", pretty([base_b]))
        text = pretty(base_b)
        bad("duplicate-member", "KW-1001", text.replace(b"{", b'{"version": "0.2.0",', 1))
        bad("trailing-value", "KW-1001", text + b"{}")
        padding = artifacts.ARTIFACT_LIMIT - len(text)
        add(kind, "size-at-limit", text + b" " * padding, known)
        bad("size-over-limit", "KW-1001", text + b" " * (padding + 1))
        # P2, P3
        edited("protocol-missing", "KW-1001", remover("protocol"))
        edited("protocol-number", "KW-1001", setter("protocol", value=2))
        edited("protocol-other", "KW-1002", setter("protocol", value="kw-other"))
        edited("protocol-and-version-other", "KW-1002",
               lambda d: d.update(protocol="kw-other", version="0.1.0"))
        bad("protocol-other-nothing-else", "KW-1002", b'{"protocol": "kw-other"}')
        edited("version-missing", "KW-1001", remover("version"))
        edited("version-null", "KW-1001", setter("version", value=None))
        for version in ("0.1.0", "0.2.1", "0.2", "1.0.0", "0.2.0 "):
            edited("version-" + version.replace(".", "-").replace(" ", "-space"), "KW-1003",
                   setter("version", value=version))
        bad("version-other-nothing-else", "KW-1003", pretty({"protocol": base_b["protocol"], "version": "0.3.0"}))
        # P4 inside the signature block
        edited("extra-member", "KW-1001", setter("comment", value="x"))
        edited("extra-signature-member", "KW-1001", setter("signature", "algorithm", value="Ed25519"))
        edited("signature-missing-epoch", "KW-1001", remover("signature", "key_epoch"))
        edited("epoch-negative", "KW-1001", setter("signature", "key_epoch", value=-1))
        edited("epoch-too-large", "KW-1001", setter("signature", "key_epoch", value=2**32))
        edited("epoch-boolean", "KW-1001", setter("signature", "key_epoch", value=False))
        edited("key-id-uppercase", "KW-1001", setter(
            "signature", "key_id", value="kwk2-" + b.key.public.key_id[5:].upper()))
        edited("suite-charset", "KW-1001", setter("signature", "suite", value="SLH_DSA"))
        # P5
        edited("suite-ed25519-alone", "KW-8001", setter("signature", "suite", value="Ed25519"))
        edited("suite-case", "KW-8001", setter("signature", "suite", value="id-mldsa87-ecdsa-p384-sha512"))
        # P9a, b, c, d
        bad("identity-unknown", "KW-1006", self.make(kind, self.stranger, kind))
        edited("epoch-unknown", "KW-1006", setter("signature", "key_epoch", value=7))
        edited("key-id-of-other-epoch", "KW-8004", lambda d: d["signature"].update(
            key_id=self.rotated_0.key.public.key_id, suite=ED25519), self.rotated_1)
        edited("key-id-of-other-identity", "KW-8004", setter("signature", "key_id", value=a.key.public.key_id))
        # A valid classic-and-lattice signature of the weaker suite, claimed for the stronger key.
        weak = clone(base_a)
        weak["signature"]["suite"] = ED25519
        bad("suite-downgrade", "KW-8004", sign_document(kind, weak, b.key))
        edited("suite-recovery", "KW-8004", setter("signature", "suite", value=SLH))
        bad("purpose-not-listed", "KW-8011", self.make(kind, self.limited, kind))
        bad("suite-forbidden", "KW-8002", base_b, forbid=[ED25519])
        bad("suite-forbidden-history", "KW-8002", base_b, forbid=[ED25519], usage="History")
        # P9e
        for slug, base in (("p384", base_a), ("ed25519", base_b)):
            split = crypto.COMPOSITE[base["signature"]["suite"]][2]
            signer = a if base is base_a else b
            message = artifacts.signer_message(base)
            changed = clone(base)
            changed["signature"]["key_epoch"] = 0
            changed["version"] = "0.2.0"
            changed[{"capability": "envelope_id", "receipt": "receipt_id", "ledger-checkpoint": "head_hash",
                     "interop-key-binding": "issued_at"}[kind]] = {
                "capability": uuid4("other"), "receipt": uuid4("other"), "ledger-checkpoint": digest("other"),
                "interop-key-binding": "2026-11-08T00:00:00Z"}[kind]
            bad(slug + "-payload-changed", "KW-1005", changed)
            second = b64decode(sign_document(kind, clone(changed), signer.key)["signature"]["value"])
            foreign = (self.device_e if base is base_a else self.device_f).key.sign(purpose, message)
            crossed = signer.key.sign(other, message)
            changes = {
                "lattice-half-altered": lambda v: flip(v, 100),
                "traditional-half-altered": lambda v: flip(v, len(v) - 1),
                "lattice-half-of-other-message": lambda v: second[:split] + v[split:],
                "traditional-half-of-other-message": lambda v: v[:split] + second[split:],
                "lattice-half-of-other-key": lambda v: foreign[:split] + v[split:],
                "traditional-half-of-other-key": lambda v: v[:split] + foreign[split:],
                "traditional-half-of-other-purpose": lambda v: v[:split] + crossed[split:],
                "lattice-half-zero": lambda v: bytes(split) + v[split:],
                "traditional-half-zero": lambda v: v[:split] + bytes(len(v) - split),
                "traditional-half-missing": lambda v: v[:split],
                "lattice-half-missing": lambda v: v[split:],
                "halves-swapped": lambda v: v[split:] + v[:split],
                "one-byte-long": lambda v: v + b"\0",
                "one-byte-short": lambda v: v[:-1],
                "cross-purpose": lambda v: crossed,
            }
            for name, change in changes.items():
                bad("%s-%s" % (slug, name), "KW-1005", with_value(base, on_bytes(change)))
            fresh = b64decode(sign_document(kind, clone(base), signer.key)["signature"]["value"])
            add(kind, slug + "-recombined-valid-halves", with_value(
                base, on_bytes(lambda v: v[:split] + fresh[split:])), known)

    # --- KW-001 ------------------------------------------------------------------------------

    def capabilities(self) -> None:
        kind = "capability"
        self.common(kind)
        a, b = self.issuer_a, self.issuer_b
        known = self.ids("issuer-a", "issuer-b")
        add = self.corpus.add

        def good(slug: str, content: Any) -> None:
            add(kind, slug, content, known)

        def bad(slug: str, content: Any, code: str = "KW-1001") -> None:
            add(kind, slug, content, known, code)

        def edited(slug: str, *path: Any, value: Any) -> None:
            bad(slug, capability(b, edit=setter(*path, value=value)))

        good("all-constraints", capability(a, "all", minimum_witnesses=10, allow_pending_review=False,
                                           time_policy="ALLOW_DEGRADED"))
        good("largest-values", capability(b, "largest", edit=lambda d: (
            d["capability"].update(maximum_quantity=10**9, ticket_ref="A" * 256),
            d["constraints"].update(maximum_offline_uses=10**6),
            d["source"].update(contract_version="\U0001f600" * 64))))
        good("empty-window", capability(b, "window", edit=setter("constraints", "expires_at", value="2000-02-29T00:00:00Z")))
        good("time-bounds", capability(b, "bounds", edit=lambda d: d["constraints"].update(
            not_before="0001-01-01T00:00:00Z", expires_at="9999-12-31T23:59:59.999999999Z")))

        def source(system: str, version: str, assurance: str) -> Edit:
            return lambda d: d["source"].update(system=system, contract_version=version, assurance=assurance)

        for system, version, assurance, valid in (
            ("axioweave", "weave-record/1", "CLASSICAL_ONLY", True),
            ("axioweave", "weave-record/1", "POST_QUANTUM", False),
            ("axioweave", "weave-record/1", "NOT_ESTABLISHED", False),
            ("axioweave", "weave-record/2", "POST_QUANTUM", True),
            ("axioweave", "weave-record/2", "NOT_ESTABLISHED", True),
            ("authorized-local-issuer", "local/1", "CLASSICAL_ONLY", False),
            ("authorized-local-issuer", "local/1", "NOT_ESTABLISHED", False),
            ("authorized-local-issuer", "weave-record/1", "CLASSICAL_ONLY", False),
            ("authorized-local-issuer", "weave-record/1", "POST_QUANTUM", False),
            ("test", "test/1", "NOT_ESTABLISHED", True),
            ("test", "test/1", "POST_QUANTUM", False),
            ("test", "weave-record/1", "NOT_ESTABLISHED", False),
            ("test", "weave-record/1", "CLASSICAL_ONLY", False),
        ):
            document = capability(b, "assurance", source(system, version, assurance))
            slug = ("assurance-%s-%s-%s" % (system, version, assurance)).lower().replace("/", "-").replace("_", "-")
            (good if valid else bad)(slug, document)

        # Strict JSON. Each input is what a lax parser would turn back into a valid document.
        def text(version: str = "local/1", **constraints: Any) -> bytes:
            return pretty(capability(b, "strict", setter("source", "contract_version", value=version), **constraints))

        plain, zero = text(), text(minimum_witnesses=0)

        def replaced(data: bytes, old: bytes, new: bytes) -> bytes:
            assert data.count(old) == 1, old
            return data.replace(old, new)

        quantity = b'"maximum_quantity": 10'
        marker = text("a\ufffdb")
        mark = "a\ufffdb".encode()
        good("json-whitespace", b" \t\r\n" + plain + b"\r\n\t ")
        good("json-compact-reordered", json.dumps(
            dict(reversed(json.loads(plain).items())), separators=(",", ":")).encode())
        good("json-escapes", replaced(replaced(plain, b'"local/1"', b'"\\u006coc\\u0061l\\/1"'),
                                      b'"version"', b'"\\u0076ersion"'))
        good("json-surrogate-pair", replaced(text("a\U0001f600b"), "\U0001f600".encode(), b"\\ud83d\\ude00"))
        good("json-control-escapes", text('\b\t\n\f\r"\\\x00\x1f'))
        good("json-del-and-separators", text("a\x7f\u2028\u2029b"))
        strict = {
            "whitespace-only": b" \n", "truncated": plain[:-3],
            "byte-order-mark": b"\xef\xbb\xbf" + plain, "utf-16": plain.decode().encode("utf-16"),
            "invalid-utf-8": replaced(marker, mark, b"a\xffb"),
            "overlong-utf-8": replaced(text("a/b"), b'"a/b"', b'"a\xc0\xafb"'),
            "encoded-surrogate": replaced(marker, mark, b"a\xed\xa0\x80b"),
            "trailing-text": plain + b"x", "trailing-comma-after": plain + b",", "trailing-nul": plain + b"\0",
            "trailing-no-break-space": plain + "\u00a0".encode(), "trailing-form-feed": plain + b"\f",
            "two-documents": plain + plain,
            "top-level-string": b'"x"', "top-level-number": b"1", "top-level-true": b"true", "top-level-null": b"null",
            "duplicate-nested": replaced(plain, b'"unit": "RATION"', b'"unit": "RATION", "unit": "RATION"'),
            "duplicate-escaped": replaced(plain, b'"version": "0.2.0"',
                                          b'"version": "0.2.0", "\\u0076ersion": "0.2.0"'),
            "lone-high-surrogate": replaced(marker, mark, b"a\\ud800b"),
            "lone-low-surrogate": replaced(marker, mark, b"a\\udc00b"),
            "reversed-surrogates": replaced(marker, mark, b"a\\ude00\\ud83db"),
            "high-surrogate-then-escape": replaced(marker, mark, b"a\\ud800\\u0041b"),
            "lone-surrogate-in-name": replaced(plain, b'"unit"', b'"\\ud800": 1, "unit"'),
            "raw-tab-in-string": replaced(text("a\tb"), b"a\\tb", b"a\tb"),
            "raw-newline-in-string": replaced(text("a\nb"), b"a\\nb", b"a\nb"),
            "raw-nul-in-string": replaced(text("a\0b"), b"a\\u0000b", b"a\0b"),
            "unknown-escape": replaced(plain, b'"local/1"', b'"\\local/1"'),
            "short-unicode-escape": replaced(plain, b'"local/1"', b'"\\u6cocal/1"'),
            "minus-zero": replaced(zero, b'"minimum_witnesses": 0', b'"minimum_witnesses": -0'),
            "fraction-zero": replaced(plain, quantity, quantity + b".0"),
            "exponent": replaced(plain, quantity, b'"maximum_quantity": 1e1'),
            "leading-zero": replaced(plain, quantity, b'"maximum_quantity": 010'),
            "plus-sign": replaced(plain, quantity, b'"maximum_quantity": +10'),
            "underscore": replaced(plain, quantity, b'"maximum_quantity": 1_0'),
            "nan": replaced(plain, quantity, b'"maximum_quantity": NaN'),
            "infinity": replaced(plain, quantity, b'"maximum_quantity": Infinity'),
            "minus-infinity": replaced(plain, quantity, b'"maximum_quantity": -Infinity'),
            "trailing-comma-in-object": replaced(plain, quantity, quantity + b","),
            "comment": plain.replace(b"{", b"{/* x */", 1), "single-quotes": plain.replace(b'"', b"'"),
        }
        for slug, data in strict.items():
            bad("json-" + slug, data)
        # With a foreign protocol, KW-1002 shows that P1 was passed.
        def probe(value: str) -> bytes:
            return ('{"protocol": "kw-other", "x": %s}' % value).encode()

        for slug, value, code in (
            ("depth-32", json.dumps(deep(31)), "KW-1002"), ("depth-33", json.dumps(deep(32)), "KW-1001"),
            ("depth-33-objects", '{"a":' * 32 + "1" + "}" * 32, "KW-1001"),
            ("depth-10000", "[" * 10000 + "]" * 10000, "KW-1001"),
            ("integer-u64-max", str(2**64 - 1), "KW-1002"), ("integer-above-u64", str(2**64), "KW-1001"),
            ("integer-i64-min", str(-(2**63)), "KW-1002"), ("integer-below-i64", str(-(2**63) - 1), "KW-1001"),
            ("integer-5000-digits", "9" * 5000, "KW-1001"),
        ):
            bad("json-" + slug, probe(value), code)

        # Structure
        for path in (("envelope_id",), ("source",), ("source", "assurance"), ("source", "record_digest"),
                     ("authority",), ("authority", "issuer_id"), ("authority", "policy_digest"),
                     ("capability", "ticket_ref"), ("capability", "maximum_quantity"), ("constraints", "expires_at"),
                     ("constraints", "maximum_offline_uses")):
            document = capability(b)
            remover(*path)(document)
            bad("missing-" + "-".join(path).replace("_", "-"), sign_document(kind, document, b.key))
        unsigned = capability(b)
        del unsigned["signature"]
        bad("missing-signature", unsigned)
        for slug, path, value in (
            ("envelope-id-uppercase", ("envelope_id",), uuid4("capability").upper()),
            ("envelope-id-version-1", ("envelope_id",), "b1e5c1a2-4f3d-1a6b-9c7e-8d2f0a1b3c4d"),
            ("envelope-id-variant", ("envelope_id",), "b1e5c1a2-4f3d-4a6b-cc7e-8d2f0a1b3c4d"),
            ("envelope-id-newline", ("envelope_id",), uuid4("capability") + "\n"),
            ("digest-uppercase", ("source", "record_digest"), "sha256:" + "AB" * 32),
            ("digest-newline", ("source", "record_digest"), digest("x") + "\n"),
            ("digest-other-algorithm", ("authority", "policy_digest"), "sha512:" + "ab" * 32),
            ("system-unknown", ("source", "system"), "hyphaweave"),
            ("contract-version-empty", ("source", "contract_version"), ""),
            ("contract-version-65", ("source", "contract_version"), "x" * 65),
            ("assurance-unknown", ("source", "assurance"), "HYBRID"),
            ("assurance-null", ("source", "assurance"), None),
            ("source-nested-extra", ("source", "comment"), "x"),
            ("authority-key-id-of-0-1", ("authority", "key_id"), "issuer-1"),
            ("ticket-charset", ("capability", "ticket_ref"), "a b"),
            ("ticket-newline", ("capability", "ticket_ref"), "ticket\n"),
            ("ticket-257", ("capability", "ticket_ref"), "a" * 257),
            ("action-unknown", ("capability", "action"), "RELEASE"),
            ("class-unknown", ("capability", "resource_class"), "food"),
            ("unit-unknown", ("capability", "unit"), "KG"),
            ("quantity-0", ("capability", "maximum_quantity"), 0),
            ("quantity-too-large", ("capability", "maximum_quantity"), 10**9 + 1),
            ("quantity-string", ("capability", "maximum_quantity"), "10"),
            ("quantity-boolean", ("capability", "maximum_quantity"), True),
            ("offline-uses-0", ("constraints", "maximum_offline_uses"), 0),
            ("offline-uses-too-large", ("constraints", "maximum_offline_uses"), 10**6 + 1),
            ("witnesses-11", ("constraints", "minimum_witnesses"), 11),
            ("witnesses-null", ("constraints", "minimum_witnesses"), None),
            ("pending-review-string", ("constraints", "allow_pending_review"), "true"),
            ("time-policy-unknown", ("constraints", "time_policy"), "LAX"),
        ):
            edited(slug, *path, value=value)
        for slug, value in BAD_TIMESTAMPS.items():
            edited("not-before-" + slug, "constraints", "not_before", value=value)
        base = capability(b)
        assert base["signature"]["value"].endswith("==")
        for slug, change in {
            "empty": lambda v: "", "unpadded": lambda v: v.rstrip("="), "extra-padding": lambda v: v + "====",
            "trailing-bits": lambda v: v[:-3] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(v[-3]) + 1] + "==",
            "url-safe": lambda v: v.replace("+", "-").replace("/", "_"), "newline": lambda v: v[:76] + "\n" + v[76:],
            "trailing-newline": lambda v: v + "\n", "too-long": lambda v: "A" * 21636,
        }.items():
            bad("value-" + slug, with_value(base, change))
        add(kind, "value-longest", with_value(base, lambda v: "A" * 21632), known, "KW-1005")

        # P5 before P7, P7 before P9
        wrong = setter("authority", "issuer_id", value=a.identity_id)
        bad("issuer-is-other-identity", capability(b, edit=wrong), "KW-1211")
        bad("issuer-mismatch-and-unknown-suite", capability(
            b, edit=lambda d: (wrong(d), d["signature"].update(suite="Ed25519"))), "KW-8001")
        bad("issuer-mismatch-and-unknown-signer", capability(self.stranger, edit=wrong), "KW-1211")
        # P9 order inside one signature
        add(kind, "order-epoch-before-key", capability(b, edit=lambda d: d["signature"].update(
            key_epoch=9, key_id="kwk2-" + "0" * 64)), known, "KW-1006", forbid=[ED25519])
        add(kind, "order-key-before-policy", capability(b, edit=setter(
            "signature", "key_id", value="kwk2-" + "0" * 64)), known, "KW-8004", forbid=[ED25519])
        add(kind, "order-purpose-before-policy", capability(self.limited), self.ids("limited"), "KW-8011", forbid=[ED25519])
        add(kind, "order-policy-before-signature", with_value(base, on_bytes(lambda v: flip(v, 0))),
            known, "KW-8002", forbid=[ED25519])
        self.component_rules(known)

    def component_rules(self, known: list[str]) -> None:
        """ECDSA DER rule and Ed25519 encoding rule, on otherwise valid signatures."""
        a, b = self.issuer_a, self.issuer_b
        base = capability(a, "ecdsa")
        value = b64decode(base["signature"]["value"])
        lattice = value[:4627]
        pair = crypto.der_decode(value[4627:])
        assert pair is not None
        r, s = pair
        n = crypto.P384_ORDER

        def integer(number: int, prefix: bytes = b"") -> bytes:
            body = prefix + number.to_bytes(max(1, number.bit_length() // 8 + 1), "big")
            return b"\x02" + bytes([len(body)]) + body

        def sequence(body: bytes) -> bytes:
            return b"\x30" + bytes([len(body)]) + body

        normal = sequence(integer(r) + integer(s))
        assert normal == value[4627:]
        short = (r.bit_length() // 8 + 1) + (s.bit_length() // 8 + 1) + 6
        low, high = min(s, n - s), max(s, n - s)
        for slug, number in (("ecdsa-low-s", low), ("ecdsa-high-s", high)):
            self.corpus.add("capability", slug, with_value(base, on_bytes(
                lambda _, x=number: lattice + sequence(integer(r) + integer(x)))), known)
        assert short <= 104
        # Pad only the smaller integer, so that the total stays within 104 bytes where possible.
        for slug, der in {
            "der-trailing-byte": normal + b"\0",
            "der-trailing-byte-inside": sequence(integer(r) + integer(s) + b"\0"),
            "der-long-form-length": b"\x30\x81" + normal[1:],
            "der-indefinite-length": b"\x30\x80" + normal[2:] + b"\0\0",
            "der-padded-r": sequence(integer(r, b"\0") + integer(s)),
            "der-padded-s": sequence(integer(r) + integer(low, b"\0")),
            "der-third-integer": sequence(integer(r) + integer(s) + integer(1)),
            "der-set-tag": b"\x31" + normal[1:],
            "raw-r-s": r.to_bytes(48, "big") + s.to_bytes(48, "big"),
            "r-zero": sequence(integer(0) + integer(s)), "s-zero": sequence(integer(r) + integer(0)),
            "both-zero": sequence(integer(0) + integer(0)),
            "r-is-order": sequence(integer(n) + integer(s)), "s-is-order": sequence(integer(r) + integer(n)),
            "s-plus-order": sequence(integer(r) + integer(s + n)),
            "s-negative": sequence(integer(r) + b"\x02\x30" + ((1 << 384) - low).to_bytes(48, "big")),
        }.items():
            self.corpus.add("capability", "ecdsa-" + slug, with_value(base, on_bytes(
                lambda _, x=der: lattice + x)), known, "KW-1005")

        base = capability(b, "ed25519")
        value = b64decode(base["signature"]["value"])
        lattice, classic = value[:3309], value[3309:]
        prepared = crypto.composite_message(ED25519, crypto.context("capability-issue"), artifacts.signer_message(base))
        hashed = hashlib.sha512(b.key.data[32:]).digest()[:32]
        scalar = int.from_bytes(hashed, "little") & ((1 << 254) - 8) | (1 << 254)
        public = b.key.public.data[1952:]

        def forged(point: bytes) -> bytes:
            """Satisfies [S]B = R + [k]A with R the identity, whatever its spelling."""
            k = int.from_bytes(hashlib.sha512(point + public + prepared).digest(), "little")
            return point + (k * scalar % crypto.ED25519_L).to_bytes(32, "little")

        identity = b"\1" + bytes(31)
        large = int.from_bytes(classic[32:], "little") + crypto.ED25519_L
        for slug, half in {
            "r-identity": forged(identity),
            "r-identity-sign-bit": forged(identity[:31] + b"\x80"),
            "r-identity-non-canonical": forged((crypto.ED25519_P + 1).to_bytes(32, "little")),
            "s-plus-order": classic[:32] + large.to_bytes(32, "little"),
        }.items():
            self.corpus.add("capability", "ed25519-" + slug, with_value(base, on_bytes(
                lambda _, x=half: lattice + x)), known, "KW-1005")

    # --- KW-002 ------------------------------------------------------------------------------

    def receipts(self) -> None:
        kind = "receipt"
        self.common(kind)
        e, f, x = self.device_e, self.device_f, self.witness_x
        w0, w1 = self.rotated_0, self.rotated_1
        known = self.ids("device-e", "device-f", "witness-x", "rotated", "limited")
        add = self.corpus.add

        def good(slug: str, content: Any, **options: Any) -> None:
            add(kind, slug, content, known, **options)

        def bad(slug: str, content: Any, code: str, **options: Any) -> None:
            add(kind, slug, content, known, code, **options)

        two = receipt(e, [w1, f], "two")
        good("two-witnesses", two)
        good("witness-retired-epoch", receipt(f, [w0], "retired"))
        good("privacy-and-parents", receipt(f, [x], "privacy", lambda d: (
            d.update(privacy={"disclosure_policy": "MINIMAL", "nullifier_scope": "s" * 128, "nullifier_hash": digest("n")}),
            d["causality"].update(parent_event_digests=[digest("parent %d" % i) for i in range(64)]))))
        good("pending-review", receipt(f, [], "pending", lambda d: d["execution"].update(
            status="PENDING_REVIEW", evidence_kind="DEVICE_DECLARATION", time_confidence="UNVERIFIED")))

        def resigned(change: Edit, base: dict[str, Any] = two, signer: Rec = e) -> dict[str, Any]:
            """Changed after the witnesses signed, then signed again by an executor."""
            document = clone(base)
            change(document)
            return sign_document(kind, document, signer.key)

        # Witness entries removed or changed without the executor
        for slug, change in {
            "witness-stripped": lambda d: d["witnesses"].pop(), "all-witnesses-stripped": lambda d: d["witnesses"].clear(),
            "witnesses-reordered": lambda d: d["witnesses"].reverse(),
            "witness-value-altered": lambda d: d["witnesses"][0].update(
                value=b64encode(flip(b64decode(d["witnesses"][0]["value"]), 5))),
            "signed-at-changed": lambda d: d["signature"].update(signed_at="2026-11-08T12:03:11Z"),
        }.items():
            document = clone(two)
            change(document)
            bad(slug, document, "KW-1005")
        # ... and with a fresh executor signature: the witnesses no longer verify
        bad("witness-stripped-and-re-signed", resigned(lambda d: d["witnesses"].pop()), "KW-1005")
        bad("witnesses-reordered-and-re-signed", resigned(lambda d: d["witnesses"].reverse()), "KW-1005")
        bad("quantity-changed-and-re-signed", resigned(setter("resource", "quantity", value=3)), "KW-1005")
        bad("witness-altered-and-re-signed", resigned(lambda d: d["witnesses"][1].update(
            value=b64encode(flip(b64decode(d["witnesses"][1]["value"]), 5)))), "KW-1005")
        single = receipt(e, [x], "single")
        good("one-witness", single)
        good("signed-at-changed-and-re-signed", resigned(setter(
            "signature", "signed_at", value="2026-11-08T12:03:11.5Z"), single))
        bad("other-executor-with-copied-witness", resigned(
            lambda d: d["signature"].update(block(f)), single, f), "KW-1005")
        bad("same-executor-other-epoch-with-copied-witness", resigned(
            lambda d: d["signature"].update(block(w1)), receipt(w0, [x], "epoch"), w1), "KW-1005")

        def witness_signs(purpose: str, message: Any = artifacts.receipt_draft) -> Edit:
            return lambda d: d["witnesses"][0].update(value=b64encode(x.key.sign(purpose, message(d))))

        bad("witness-with-executor-purpose", receipt(
            e, [x], "purpose", edit_witnessed=witness_signs("receipt-execute")), "KW-1005")
        bad("witness-over-executor-message", receipt(
            e, [x], "message", edit_witnessed=witness_signs("receipt-witness", artifacts.signer_message)), "KW-1005")
        document = receipt(e, [x], "purpose-2")
        bad("executor-with-witness-purpose", sign_document(kind, document, e.key, "receipt-witness"), "KW-1005")
        # P6
        bad("witness-repeated", receipt(e, [x, x], "repeated"), "KW-1011")
        bad("witness-repeated-other-epoch", receipt(e, [w0, w1], "repeated-epoch"), "KW-1011")
        bad("witness-is-executor", receipt(e, [e], "self"), "KW-1011")
        bad("witness-is-executor-other-epoch", receipt(w1, [w0], "self-epoch"), "KW-1011")
        bad("witness-repeated-and-unknown-suite", receipt(e, [x, x], "order", lambda d: d["witnesses"][1].update(
            suite="Ed25519")), "KW-8001")
        bad("witness-unknown-suite", receipt(e, [x], "suite", lambda d: d["witnesses"][0].update(
            suite="Ed25519")), "KW-8001")
        # P9 for witnesses
        bad("witness-unknown", receipt(e, [self.stranger], "unknown"), "KW-1006")
        bad("witness-unknown-epoch", receipt(e, [x], "unknown-epoch", lambda d: d["witnesses"][0].update(
            key_epoch=3)), "KW-1006")
        bad("witness-key-of-other-epoch", receipt(e, [w1], "other-epoch", lambda d: d["witnesses"][0].update(
            key_id=w0.key.public.key_id)), "KW-8004")
        bad("witness-other-suite", receipt(e, [x], "other-suite", lambda d: d["witnesses"][0].update(
            suite=ED25519)), "KW-8004")
        bad("witness-purpose-not-listed", receipt(e, [self.limited], "limited"), "KW-8011")
        bad("witness-suite-forbidden", receipt(e, [f], "forbidden"), "KW-8002", forbid=[ED25519])
        bad("executor-checked-first", receipt(self.stranger, [x], "first", lambda d: d["witnesses"][0].update(
            key_id="kwk2-" + "0" * 64)), "KW-1006")
        bad("first-witness-decides", receipt(e, [x, self.stranger], "second", lambda d: d["witnesses"][0].update(
            key_id="kwk2-" + "0" * 64)), "KW-8004")

        # Structure
        def edited(slug: str, change: Edit, witnesses: list[Rec] | None = None) -> None:
            bad(slug, receipt(f, witnesses or [], "structure", change), "KW-1001")

        for path in (("receipt_id",), ("operation_id",), ("source_capability_digest",), ("resource", "unit"),
                     ("execution", "executed_at"), ("causality",), ("signature", "signed_at")):
            edited("missing-" + "-".join(path).replace("_", "-"), remover(*path))
        document = clone(receipt(f, [], "structure"))
        del document["witnesses"]
        bad("missing-witnesses", document, "KW-1001")
        parent = digest("parent")
        for slug, path, value in (
            ("quantity-0", ("resource", "quantity"), 0), ("status-unknown", ("execution", "status"), "DONE"),
            ("evidence-kind-unknown", ("execution", "evidence_kind"), "PHOTO"),
            ("time-confidence-unknown", ("execution", "time_confidence"), "HIGH"),
            ("privacy-null", ("privacy",), None), ("privacy-empty", ("privacy",), {}),
            ("nullifier-scope-129", ("privacy",), {"disclosure_policy": "NONE", "nullifier_scope": "s" * 129}),
            ("parent-repeated", ("causality", "parent_event_digests"), [parent, parent]),
            ("65-parents", ("causality", "parent_event_digests"), [digest("parent %d" % i) for i in range(65)]),
            ("executed-at-30-february", ("execution", "executed_at"), "2026-02-30T00:00:00Z"),
            ("signed-at-30-february", ("signature", "signed_at"), "2026-02-30T00:00:00Z"),
            ("signed-at-null", ("signature", "signed_at"), None),
        ):
            edited(slug, setter(*path, value=value))
        edited("witness-with-signed-at", lambda d: d["witnesses"][0].update(signed_at=TIME), [x])
        edited("witness-algorithm-of-0-1", lambda d: d["witnesses"][0].update(algorithm="Ed25519"), [x])
        document = receipt(f, [], "eleven")
        document["witnesses"] = [
            {"identity_id": "kwi2-" + stream("eleven %d" % i, 32).hex(), "key_epoch": 0, "key_id": "kwk2-" + "0" * 64,
             "suite": ED25519, "value": "AAAA"} for i in range(11)]
        bad("11-witnesses", sign_document(kind, document, f.key), "KW-1001")

    # --- KW-005 and binding ------------------------------------------------------------------

    def checkpoints(self) -> None:
        kind = "ledger-checkpoint"
        self.common(kind)
        a, b = self.issuer_a, self.issuer_b
        known = self.ids("issuer-a", "issuer-b")
        add = self.corpus.add
        add(kind, "seq-1", checkpoint(b, seq=1), known)
        add(kind, "seq-largest", checkpoint(b, seq=2**63 - 1), known)
        for slug, change in {
            "seq-0": setter("seq", value=0), "seq-too-large": setter("seq", value=2**63),
            "missing-first-event-hash": remover("first_event_hash"), "missing-head-hash": remover("head_hash"),
            "missing-seq": remover("seq"), "missing-created-at": remover("created_at"),
            "head-hash-newline": setter("head_hash", value=digest("x") + "\n"),
            "created-at-second-60": setter("created_at", value=BAD_TIMESTAMPS["second-60"]),
        }.items():
            add(kind, slug, checkpoint(b, edit=change), known, "KW-1001")
        add(kind, "identity-is-other", checkpoint(b, edit=setter("identity_id", value=a.identity_id)), known, "KW-1211")
        add(kind, "identity-is-other-and-signer-unknown", checkpoint(
            self.stranger, edit=setter("identity_id", value=a.identity_id)), known, "KW-1211")

    def bindings(self) -> None:
        kind = "interop-key-binding"
        self.common(kind)
        a, b = self.issuer_a, self.issuer_b
        known = self.ids("issuer-a", "issuer-b")
        add = self.corpus.add
        add(kind, "issuer-role", binding(b, "weave-issuer", "issuer"), known)
        for slug, change in {
            "role-unknown": setter("role", value="owner"), "missing-role": remover("role"),
            "wr-key-id-uppercase": setter("wr_key_id", value="ed25519:" + "AB" * 16),
            "wr-key-id-long": setter("wr_key_id", value="ed25519:" + "ab" * 32),
            "wr-public-key-31-bytes": setter("wr_public_key", value=b64encode(bytes(range(31)))),
            "wr-public-key-unpadded": lambda d: d.update(wr_public_key=d["wr_public_key"].rstrip("=")),
            "issued-at-30-february": setter("issued_at", value="2026-02-30T00:00:00Z"),
        }.items():
            add(kind, slug, binding(b, edit=change), known, "KW-1001")
        add(kind, "wr-proof-63-bytes", binding(b, edit_proved=setter(
            "wr_proof", value=b64encode(bytes(63)))), known, "KW-1001")
        add(kind, "missing-wr-proof", binding(b, edit_proved=remover("wr_proof")), known, "KW-1001")
        add(kind, "identity-is-other", binding(b, edit=setter("identity_id", value=a.identity_id)), known, "KW-1211")

        def weave_point(point: bytes) -> Edit:
            """A key for which a lax verifier accepts (identity, 0) over every message."""
            return lambda d: d.update(wr_public_key=b64encode(point), wr_key_id=artifacts.wr_key_id(point),
                                      wr_proof=b64encode(b"\1" + bytes(63)))

        identity = b"\1" + bytes(31)
        for slug, point in {
            "identity": identity, "identity-sign-bit": identity[:31] + b"\x80",
            "order-2": (crypto.ED25519_P - 1).to_bytes(32, "little"), "order-4": bytes(32),
            "order-8": bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            "non-canonical": (crypto.ED25519_P + 1).to_bytes(32, "little"),
        }.items():
            add(kind, "wr-public-key-" + slug, binding(b, edit_proved=weave_point(point)), known, "KW-8003")
        add(kind, "wr-key-id-of-other-key", binding(b, edit=setter(
            "wr_key_id", value=artifacts.wr_key_id(wr_key("other")[1]))), known, "KW-8004")
        off_curve = next(p for p in (bytes([i]) + bytes(31) for i in range(2, 50)) if not self.on_curve(p))
        add(kind, "wr-public-key-not-on-curve", binding(b, edit_proved=weave_point(off_curve)), known, "KW-1005")
        secret, _ = wr_key("weave-device")

        def proof(message: Any) -> Edit:
            return lambda d: d.update(wr_proof=b64encode(secret.sign(message(d))))

        prefix = b"koinoweave/2/interop-key-binding\n"
        for slug, change in {
            "altered": lambda d: d.update(wr_proof=b64encode(flip(b64decode(d["wr_proof"]), 40))),
            "without-prefix": proof(lambda d: artifacts.binding_proof_message(d)[len(prefix):]),
            "over-signature-block": proof(lambda d: prefix + encoding.canonicalize(
                {n: v for n, v in d.items() if n != "wr_proof"})),
            "by-other-key": lambda d: d.update(wr_proof=b64encode(
                wr_key("other")[0].sign(artifacts.binding_proof_message(d)))),
            "copied-from-other-identity": setter("wr_proof", value=binding(a)["wr_proof"]),
        }.items():
            add(kind, "wr-proof-" + slug, binding(b, edit_proved=change), known, "KW-1005")
        add(kind, "wr-proof-changed-after-signing", {**binding(b), "wr_proof": b64encode(
            flip(b64decode(binding(b)["wr_proof"]), 40))}, known, "KW-1005")

    @staticmethod
    def on_curve(encoded: bytes) -> bool:
        p = crypto.ED25519_P
        y2 = pow(int.from_bytes(encoded, "little"), 2, p)
        d = -121665 * pow(121666, -1, p) % p
        x2 = (y2 - 1) * pow(d * y2 + 1, -1, p) % p
        return x2 == 0 or pow(x2, (p - 1) // 2, p) == 1

    # --- KW-004 ------------------------------------------------------------------------------

    def state(self, slug: str, content: Any, before: list[str], state: str, head: Rec | None,
              issues: list[tuple[Rec | str | None, str]] | None = None, keys: dict[Any, Any] | None = None,
              forbid: list[str] | None = None) -> None:
        """``keys``: record that introduced the key -> state, or (state, accept_until)."""
        rows = None
        if keys is not None:
            rows = []
            for record, verdict in keys.items():
                name, until = verdict if isinstance(verdict, tuple) else (verdict, None)
                rows.append({"epoch": record.epoch, "key_id": record.key.public.key_id, "state": name,
                             "accept_until": until})
            rows.sort(key=lambda row: (row["epoch"], row["key_id"]))
        listed = [{"record_digest": r.digest if isinstance(r, Rec) else r, "code": code} for r, code in issues or []]
        listed.sort(key=lambda item: (item["record_digest"] or "", item["code"]))
        self.corpus.add("identity-records", slug, content, before, forbid=forbid, state=state,
                        head=head.digest if head else None, issues=listed, keys=rows)

    def identity_states(self) -> None:
        r = self.records
        g = r.genesis("chain")
        until = "2026-12-01T00:00:00Z"
        r1 = r.rotate(g, "chain/r1")
        rx = r.rotate(g, "chain/rx", P384)
        c = r.recover(r1, "chain/c")
        ry = r.rotate(rx, "chain/ry")
        r3 = r.rotate(c, "chain/r3")
        v = r.revoke(g)
        cg = r.recover(g, "chain/cg", reason="device-loss")
        k2 = r.rotate(g, "chain/k2")
        c8 = r.recover(k2, "chain/c8")
        vr = r.revoke(g, "recovery", "key-compromise")
        c2 = r.recover(cg, "chain/c2", 2)
        r2 = r.rotate(r1, "chain/r2", accept_until="2026-12-02T00:00:00.5Z")
        c11 = r.recover(r2, "chain/c11", compromised=[0])
        vc = r.revoke(c)
        vrc = r.revoke(c, "recovery")
        c_after = r.recover(c, "chain/c-after", 2)
        back = r.rotate(cg, "chain/r1")  # the key of r1 again, at epoch 65537 of another branch
        records = {"back": back, "g": g, "r1": r1, "rx": rx, "c": c, "ry": ry, "r3": r3, "v": v, "cg": cg, "k2": k2, "c8": c8,
                   "vr": vr, "c2": c2, "r2": r2, "c11": c11, "vc": vc, "vrc": vrc, "c-after": c_after}
        self.chain = records
        files = {name: self.corpus.put("identities/chain/%s.json" % name, carrier(record))
                 for name, record in records.items()}
        old = ("retired", until)

        def orders(slug: str, arrivals: list[str], state: str, head: Rec | None, keys: dict[Any, Any]) -> None:
            for number, arrival in enumerate(arrivals, 1):
                names = arrival.split()
                self.state("%s-order-%d" % (slug, number), files[names[-1]], [files[n] for n in names[:-1]],
                           state, head, keys=keys)

        # The numbers are those of kw-004-identity-0.2.md section 5.
        orders("genesis", ["g"], "ACTIVE", g, {g: "active"})
        orders("example-1-rotate", ["g r1"], "ACTIVE", r1, {g: old, r1: "active"})
        orders("example-2-fork", ["g r1 rx", "g rx r1"], "CONFLICT", None, {g: "none", r1: "none", rx: "none"})
        lost = "compromised"
        orders("example-3-recovered-fork", ["g r1 rx c", "g r1 c rx", "g rx r1 c"], "ACTIVE", c,
               {g: old, r1: lost, rx: lost, c: "active"})
        orders("example-4-late-superseded", ["g r1 rx c ry", "g rx ry r1 c", "g r1 c rx ry", "g rx r1 ry c"],
               "ACTIVE", c, {g: old, r1: lost, rx: lost, ry: lost, c: "active"})
        orders("example-5-rotate-after-recover", ["g r1 rx c r3", "g r1 c r3 rx", "g rx r1 c r3"], "ACTIVE", r3,
               {g: old, r1: lost, rx: lost, c: old, r3: "active"})
        orders("example-6-stopped", ["g v"], "STOPPED", v, {g: "none"})
        orders("example-7-recovered-stop", ["g v cg", "g cg v"], "ACTIVE", cg, {g: lost, cg: "active"})
        orders("example-8-two-recovers", ["g cg k2 c8", "g k2 c8 cg", "g k2 cg c8"], "CONFLICT", None,
               {g: lost, cg: lost, k2: lost, c8: lost})
        orders("example-9-revoked", ["g cg k2 c8 vr", "g vr cg k2 c8", "g k2 c8 vr cg"], "REVOKED", None,
               {g: lost, cg: lost, k2: lost, c8: lost})
        orders("example-10-two-generations", ["g cg c2"], "ACTIVE", c2, {g: lost, cg: lost, c2: "active"})
        orders("example-11-listed-epoch", ["g r1 r2 c11"], "ACTIVE", c11,
               {g: lost, r1: ("retired", "2026-12-02T00:00:00.5Z"), r2: lost, c11: "active"})
        # `compromised` belongs to the key_id, not to an epoch or branch.
        orders("key-back-on-other-branch", ["g cg back"], "ACTIVE", back, {g: lost, cg: old, back: "active"})
        orders("compromised-key-at-another-epoch", ["g r1 cg back", "g cg back r1", "g cg r1 back"], "ACTIVE", back,
               {g: lost, r1: lost, cg: old, back: lost})
        orders("rotate-against-revoke", ["g r1 v", "g v r1"], "CONFLICT", None, {g: "none", r1: "none"})
        orders("rotate-against-revoke-recovered", ["g r1 v c", "g v r1 c", "g r1 c v"], "ACTIVE", c,
               {g: old, r1: lost, c: "active"})
        orders("recover-from-earlier-record", ["g r1 cg", "g cg r1"], "ACTIVE", cg, {g: lost, r1: lost, cg: "active"})
        orders("fork-after-recover", ["g r1 c r3 vc", "g r1 c vc r3"], "CONFLICT", None,
               {g: "none", r1: lost, c: "none", r3: "none"})
        orders("fork-after-recover-recovered", ["g r1 c r3 vc c-after", "g r1 c c-after vc r3"], "ACTIVE", c_after,
               {g: old, r1: lost, c: lost, r3: lost, c_after: "active"})
        orders("stopped-after-recover", ["g r1 c vc"], "STOPPED", vc, {g: "none", r1: lost, c: "none"})
        orders("revoked-after-recover", ["g r1 c vrc", "g r1 rx c vrc"][:1], "REVOKED", None,
               {g: "none", r1: lost, c: "none"})
        orders("revoked-then-rotate", ["g vr r1", "g r1 vr"], "REVOKED", None, {g: "none", r1: "none"})

        everything = [ry, r3, c, rx, r1, g]
        final = {g: old, r1: lost, rx: lost, ry: lost, c: old, r3: "active"}
        self.state("one-file-children-first", carrier(*everything), [], "ACTIVE", r3, keys=final)
        self.state("one-file-sorted", carrier(*sorted(everything, key=lambda x: (x.raw["seq"], x.digest))), [],
                   "ACTIVE", r3, keys=final)
        self.state("one-file-records-repeated", carrier(g, r1, g, r1, r1), [], "ACTIVE", r1)
        self.state("same-file-again", files["r1"], [files["g"], files["r1"]], "ACTIVE", r1)

        def broken(record: Rec, index: int = 0, position: int = 50) -> dict[str, Any]:
            raw = clone(record.raw)
            entry = raw["signatures"][index]
            entry["value"] = b64encode(flip(b64decode(entry["value"]), position))
            return raw

        self.state("held-record-with-other-signature", carrier(broken(g), r1), [files["g"]], "ACTIVE", r1)
        self.state("copy-with-bad-signature-first", carrier(g, broken(r1), r1), [], "ACTIVE", r1)
        self.state("copy-with-bad-signature-last", carrier(g, r1, broken(r1)), [], "ACTIVE", r1)
        self.state("bad-signature-and-its-child", carrier(g, broken(r1), r2), [], "ACTIVE", g,
                   [(r1, "KW-1005"), (r2, "KW-8007")])
        self.state("failure-does-not-stop-others", carrier(g, broken(rx), r1, r2), [], "ACTIVE", r2, [(rx, "KW-1005")])
        same = r.rotate(g, "chain/r1", accept_until="2026-12-03T00:00:00Z")
        self.state("same-key-on-two-branches", carrier(same), [files["g"], files["r1"]], "CONFLICT", None)

        # The other suite, and a changed recovery key
        p0 = r.genesis("strong", P384)
        p1 = r.rotate(p0, "strong/r1", P384)
        fresh = self.ring.recovery("strong/recovery-1")
        p2 = r.recover(p1, "strong/c1", suite=P384, reason="device-loss", new_recovery=fresh)
        p3 = r.recover(p2, "strong/c2", 2, P384, reason="device-loss")
        self.strong = [p0, p1, p2, p3]
        self.state("foreign-record-repeated", carrier(g, p0, broken(p0), r1, p0), [], "ACTIVE", r1, [(p0, "KW-8007")])
        self.state("p384-with-new-recovery-key", carrier(p0, p1, p2, p3), [], "ACTIVE", p3,
                   keys={p0: old, p1: lost, p2: lost, p3: "active"})
        strong = self.corpus.put("identities/strong.json", carrier(p0, p1, p2))
        self.state("recovery-revoke-by-new-key", carrier(r.revoke(p2, "recovery")), [strong], "REVOKED", None)
        stale = r.recover(p2, "strong/stale", 2, P384, signers=[
            (kw004.RECOVERY, p1.recovery), (kw004.POSSESSION, self.ring.composite("strong/stale", P384))])
        self.state("recover-by-old-recovery-key", carrier(stale), [strong], "ACTIVE", p2, [(stale, "KW-8004")])

        # Policy: S is the Ed25519 suite, T the P-384 suite
        a1 = r.recover(r1, "chain/alg", suite=P384, reason="algorithm-failure")
        after = r.rotate(a1, "chain/alg-s")
        self.state("algorithm-failure", carrier(g, r1, a1), [], "ACTIVE", a1, keys={g: lost, r1: lost, a1: "active"})
        m0 = r.genesis("mixed", P384)
        m1 = r.rotate(m0, "mixed/r1")
        m2 = r.recover(m1, "mixed/c1", suite=P384, reason="algorithm-failure")
        self.state("algorithm-failure-other-suite-only-retired", carrier(m0, m1, m2), [], "ACTIVE", m2,
                   keys={m0: old, m1: lost, m2: "active"})
        s_only = [ED25519]
        self.state("example-12-forbidden", carrier(g, r1), [], "NONE", None, [(g, "KW-8002"), (r1, "KW-8002")],
                   forbid=s_only, keys={})
        self.state("example-13-vouched", carrier(g, r1, a1), [], "ACTIVE", a1, forbid=s_only,
                   keys={g: lost, r1: lost, a1: "active"})
        self.state("example-14-after-the-vouching-record", carrier(g, r1, a1, after), [], "ACTIVE", a1,
                   [(after, "KW-8002")], forbid=s_only)
        same_suite = r.recover(g, "chain/same-suite", reason="algorithm-failure")
        self.state("example-15-same-suite", carrier(same_suite), [files["g"]], "ACTIVE", g, [(same_suite, "KW-8007")])
        self.state("forbidden-sibling-is-not-vouched", carrier(g, k2, r1, a1), [], "ACTIVE", a1,
                   [(k2, "KW-8002")], forbid=s_only)
        self.state("forbidden-recover-does-not-vouch", carrier(g, r1, c), [], "NONE", None,
                   [(g, "KW-8002"), (r1, "KW-8002"), (c, "KW-8002")], forbid=s_only)
        self.state("bad-recover-does-not-vouch", carrier(g, r1, broken(a1)), [], "NONE", None,
                   [(g, "KW-8002"), (r1, "KW-8002"), (a1, "KW-1005")], forbid=s_only)
        self.state("bad-signature-is-not-vouched", carrier(g, broken(r1), a1), [], "NONE", None,
                   [(g, "KW-8002"), (r1, "KW-1005"), (a1, "KW-8007")], forbid=s_only)
        self.state("recovery-revoke-vouches", carrier(g, vr), [], "REVOKED", None, forbid=s_only)
        self.state("held-records-survive-tightening", files["r1"], [files["g"], files["r1"]], "ACTIVE", r1, forbid=s_only)
        self.state("operational-revoke-forbidden", carrier(v), [files["g"]], "ACTIVE", g, [(v, "KW-8002")], forbid=s_only)
        self.state("forbidden-recovery-suite", carrier(c), [files["g"], files["r1"]], "ACTIVE", r1,
                   [(c, "KW-8002")], forbid=[SLH])
        self.state("policy-after-signature", carrier(broken(r1)), [files["g"]], "ACTIVE", g, [(r1, "KW-1005")], forbid=s_only)

        # The pipeline of an artifact does not look at key or identity state.
        for slug, names, signer in (("compromised-key", "g r1 c", r1), ("superseded-key", "g r1 c rx", rx),
                                    ("identity-revoked", "g vr", g), ("identity-in-conflict", "g r1 rx", rx)):
            self.corpus.add("capability", "pipeline-ignores-" + slug, capability(signer, slug),
                            [files[n] for n in names.split()])
        self.record_failures(files)

    def record_failures(self, files: dict[str, str]) -> None:
        r, chain = self.records, self.chain
        g, r1, c, v, vr = (chain[name] for name in ("g", "r1", "c", "v", "vr"))
        held = [files["g"]]

        def refused(slug: str, code: str, record: Any, before: list[str] = held, head: Rec | None = g,
                    state: str = "ACTIVE", early: bool = False, **options: Any) -> None:
            raw = record.raw if isinstance(record, Rec) else record
            name = None if early else kw004.record_digest(raw)
            identity = options.pop("identity", g.identity_id)
            self.state(slug, carrier(raw, identity=identity), before, state, head, [(name, code)], **options)

        def rotated(slug: str, code: str, edit: Edit, early: bool = True) -> None:
            refused(slug, code, r.rotate(g, "chain/r1", edit=edit), early=early)

        def first(slug: str, code: str, edit: Edit, early: bool = True, **options: Any) -> None:
            """A genesis that never becomes valid; its id is recomputed unless ``edit`` runs later."""
            def change(raw: dict[str, Any]) -> None:
                edit(raw)
                if isinstance(raw.get("identity_id"), str) and "body" in raw:
                    raw["identity_id"] = kw004.identity_id(raw)
            record = r.genesis("invalid", edit=change, **options)
            refused(slug, code, record, [], None, "NONE", early, identity=record.raw["identity_id"])

        # P1 to P4
        filler = "A" * 21632
        big = clone(r1.raw)
        big["body"]["key"]["public_key"] = "A" * 4096
        big["signatures"] = [dict(big["signatures"][0], value=filler) for _ in range(3)]
        assert len(encoding.canonicalize(big)) > kw004.RECORD_LIMIT
        refused("record-too-large", "KW-1001", big, early=True)
        rotated("protocol-missing", "KW-1001", remover("protocol"))
        rotated("protocol-other", "KW-1002", setter("protocol", value="kw-capability"))
        rotated("version-missing", "KW-1001", remover("version"))
        rotated("version-0-1-0", "KW-1003", setter("version", value="0.1.0"))
        rotated("version-0-2-1", "KW-1003", setter("version", value="0.2.1"))
        body = ("body",)
        for slug, change in {
            "extra-member": setter("comment", value="x"), "extra-body-member": setter("body", "comment", value="x"),
            "epoch-inside-key": setter("body", "key", "epoch", value=1), "type-unknown": setter("type", value="retire"),
            "body-of-other-type": setter(*body, value=v.raw["body"]), "missing-issued-at": remover("issued_at"),
            "missing-accept-until": remover("body", "accept_until"),
            "purposes-empty": setter("body", "purposes", value=[]),
            "purposes-unsorted": setter("body", "purposes", value=["identity-control", "capability-issue"]),
            "purposes-repeated": setter("body", "purposes", value=["identity-control", "identity-control"]),
            "purposes-without-control": setter("body", "purposes", value=["capability-issue"]),
            "purposes-with-recovery": setter("body", "purposes", value=["identity-control", "identity-recovery"]),
            "purposes-with-proof": setter("body", "purposes", value=["identity-control", "identity-proof-of-possession"]),
            "rotate-seq-0": setter("seq", value=0), "rotate-without-previous": setter("previous_digest", value=None),
            "issued-at-30-february": setter("issued_at", value="2026-02-30T00:00:00Z"),
            "accept-until-30-february": setter("body", "accept_until", value="2026-02-30T00:00:00Z"),
            "epoch-boolean": setter("body", "epoch", value=True), "epoch-too-large": setter("body", "epoch", value=2**32),
        }.items():
            rotated(slug, "KW-1001", change)
        for slug, change in {
            "genesis-seq-1": setter("seq", value=1), "genesis-seq-false": setter("seq", value=False),
            "genesis-epoch-1": setter("body", "epoch", value=1),
            "genesis-with-previous": setter("previous_digest", value=digest("x")),
            "genesis-nonce-31-bytes": setter("body", "nonce", value=b64encode(bytes(31))),
            "genesis-recovery-key-null": setter("body", "recovery_key", value=None),
        }.items():
            first(slug, "KW-1001", change)
        for slug, value in (("unsorted", [1, 0]), ("repeated", [0, 0])):
            refused("compromised-epochs-" + slug, "KW-1001", r.recover(
                r1, "chain/c", edit=setter("body", "compromised_epochs", value=value)),
                held + [files["r1"]], r1, early=True)
        refused("recover-reason-unknown", "KW-1001", r.recover(g, "chain/cg", reason="other"), early=True)
        refused("revoke-authority-unknown", "KW-1001", r.revoke(g, edit=setter(
            "body", "authority", value="owner")), early=True)
        one = r1.raw["signatures"]
        for slug, value, code in (
            ("no-signature", [], "KW-1001"), ("four-signatures", one + one, "KW-1001"),
            ("signature-missing", one[:1], "KW-8007"), ("signature-extra", one + one[1:], "KW-8007"),
            ("signature-repeated", [one[0], one[0]], "KW-8007"), ("signatures-reordered", one[::-1], "KW-8007"),
        ):
            refused(slug, code, {**r1.raw, "signatures": value}, early=True)
        # P5
        rotated("key-suite-unknown", "KW-8001", setter("body", "key", "suite", value="Ed25519"))
        rotated("key-suite-unknown-and-malformed", "KW-8001", setter(
            "body", "key", value={"suite": "Ed25519", "public_key": "AAAA"}))
        first("recovery-suite-unknown", "KW-8001", setter("body", "recovery_key", "suite", value="SLH-DSA-SHA2-256s"))
        unknown = clone(r1.raw)
        unknown["signatures"][1]["suite"] = "Ed25519"
        refused("signature-suite-unknown", "KW-8001", unknown, early=True)

        # I1
        lattice_s, lattice_t = (self.ring.composite("chain/" + n, s).public.data[:-size]
                                for n, s, size in (("r1", ED25519, 32), ("rx", P384, 97)))
        point = chain["rx"].key.public.data[2592:]
        spki = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200") + point
        odd = point[96] & 1
        p = crypto.ED25519_P
        for slug, suite, data in (
            ("key-one-byte-short", ED25519, r1.key.public.data[:-1]),
            ("key-one-byte-long", P384, chain["rx"].key.public.data + b"\0"),
            ("key-of-other-suite-length", P384, r1.key.public.data),
            ("p384-compressed", P384, lattice_t + bytes([2 + odd]) + point[1:49]),
            ("p384-hybrid", P384, lattice_t + bytes([6 + odd]) + point[1:]),
            ("p384-hybrid-wrong-parity", P384, lattice_t + bytes([7 - odd]) + point[1:]),
            ("p384-spki", P384, lattice_t + spki),
            ("p384-off-curve", P384, lattice_t + flip(point, 96)),
            ("p384-infinity-padded", P384, lattice_t + bytes(97)),
            ("p384-coordinate-not-reduced", P384, lattice_t + b"\4" + b"\xff" * 96),
            ("ed25519-order-4", ED25519, lattice_s + bytes(32)),
            ("ed25519-order-4-sign-bit", ED25519, lattice_s + bytes(31) + b"\x80"),
            ("ed25519-identity", ED25519, lattice_s + b"\1" + bytes(31)),
            ("ed25519-identity-sign-bit", ED25519, lattice_s + b"\1" + bytes(30) + b"\x80"),
            ("ed25519-order-2", ED25519, lattice_s + (p - 1).to_bytes(32, "little")),
            ("ed25519-order-8-a", ED25519, lattice_s + bytes.fromhex(
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")),
            ("ed25519-order-8-a-sign-bit", ED25519, lattice_s + bytes.fromhex(
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")),
            ("ed25519-order-8-b", ED25519, lattice_s + bytes.fromhex(
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")),
            ("ed25519-y-is-p", ED25519, lattice_s + p.to_bytes(32, "little")),
            ("ed25519-y-is-p-plus-3", ED25519, lattice_s + (p + 3).to_bytes(32, "little")),
            ("ed25519-y-largest", ED25519, lattice_s + b"\xff" * 32),
        ):
            rotated("key-" + slug.removeprefix("key-"), "KW-8003", setter(
                "body", "key", value={"suite": suite, "public_key": b64encode(data)}))
        first("recovery-key-47-bytes", "KW-8003", setter("body", "recovery_key", "public_key", value=b64encode(bytes(47))))
        rotated("malformed-key-before-suite-class", "KW-8003", setter(
            "body", "key", value={"suite": SLH, "public_key": b64encode(bytes(47))}))
        # I2
        slh = self.ring.recovery("chain/recovery-0")
        rotated("key-has-recovery-suite", "KW-8007", setter("body", "key", value=key_object(slh)))
        first("recovery-key-has-operational-suite", "KW-8007", setter("body", "recovery_key", value=key_object(r1.key)))
        refused("operational-revoke-signed-by-recovery", "KW-8007", r.revoke(
            g, signers=[(kw004.RECOVERY, g.recovery)]), early=True)
        refused("recover-signed-by-operational-key", "KW-8007", r.recover(
            g, "chain/cg", signers=[(kw004.CONTROL, g.key), (kw004.POSSESSION, chain["cg"].key)]), early=True)
        spare = self.ring.recovery("chain/recovery-spare")
        refused("new-recovery-key-without-its-signature", "KW-8007", r.recover(
            g, "chain/cg", new_recovery=spare,
            signers=[(kw004.RECOVERY, g.recovery), (kw004.POSSESSION, chain["cg"].key)]), early=True)

        # I3
        wrong_id = r.genesis("invalid", edit=setter("issued_at", value="2026-11-08T00:00:00Z"))
        refused("genesis-id-not-recomputed", "KW-8007", wrong_id, [], None, "NONE", identity=wrong_id.identity_id)
        rival = r.genesis("rival")
        refused("record-of-other-identity", "KW-8007", rival)
        refused("parent-unknown", "KW-8007", chain["r2"])
        refused("nothing-held", "KW-8007", r1, [], None, "NONE", keys={})
        refused("parent-of-other-identity", "KW-8007", r.rotate(g, "chain/r1", edit=setter(
            "previous_digest", value=self.issuer_b.digest)), held + self.ids("issuer-b"))
        stopped = held + [files["v"]]
        refused("rotate-after-revoke", "KW-8007", r.rotate(v, "chain/r1"), stopped, v, "STOPPED")
        refused("recover-after-revoke", "KW-8007", r.recover(v, "chain/c"), stopped, v, "STOPPED")
        refused("recover-after-recovery-revoke", "KW-8007", r.recover(vr, "chain/c"), held + [files["vr"]], None, "REVOKED")
        rotated("seq-skipped", "KW-8007", setter("seq", value=2), False)
        rotated("rotate-epoch-skipped", "KW-8007", setter("body", "epoch", value=2), False)
        rotated("rotate-epoch-repeated", "KW-8007", setter("body", "epoch", value=0), False)
        refused("recover-epoch-parent-plus-1", "KW-8007", r.recover(g, "chain/cg", edit=setter("body", "epoch", value=1)))
        refused("recover-epoch-of-generation-2", "KW-8007", r.recover(g, "chain/cg", 2))
        refused("second-recover-epoch-of-generation-1", "KW-8007", r.recover(chain["cg"], "chain/c2", 1),
                held + [files["cg"]], chain["cg"])
        two = held + [files["r1"]]
        refused("key-of-ancestor", "KW-8007", r.rotate(r1, "", key=g.key), two, r1)
        refused("key-of-parent", "KW-8007", r.rotate(g, "", key=g.key))

        def spliced(label: str, lattice: SecretKey, classic: SecretKey) -> SecretKey:
            return self.ring.add(label, SecretKey(ED25519, lattice.data[:32] + classic.data[32:]))

        new = self.ring.composite("chain/fresh", ED25519)
        refused("lattice-component-of-ancestor", "KW-8007", r.rotate(
            r1, "", key=spliced("chain/spliced-lattice", g.key, new)), two, r1)
        refused("traditional-component-of-ancestor", "KW-8007", r.rotate(
            r1, "", key=spliced("chain/spliced-traditional", new, g.key)), two, r1)
        refused("recovery-key-of-ancestor", "KW-8007", r.recover(g, "chain/cg", new_recovery=g.recovery))
        refused("key-of-other-pinned-identity", "KW-8007", r.rotate(g, "", key=self.issuer_b.key),
                held + self.ids("issuer-b"))
        refused("component-of-other-pinned-identity", "KW-8007", r.rotate(
            g, "", key=spliced("chain/spliced-foreign", new, self.issuer_b.key)), held + self.ids("issuer-b"))
        twin = r.genesis("twin", key=self.issuer_b.key)
        refused("genesis-with-key-of-pinned-identity", "KW-8007", twin, self.ids("issuer-b"), None, "NONE",
                identity=twin.identity_id)
        self.state("genesis-with-key-of-unknown-identity", carrier(twin), [], "ACTIVE", twin)
        refused("compromised-epoch-unknown", "KW-8007", r.recover(r1, "chain/c", compromised=[0, 7]), two, r1)
        refused("compromised-epoch-of-own-key", "KW-8007", r.recover(r1, "chain/c", compromised=[65536]), two, r1)
        refused("compromised-epoch-of-sibling-only", "KW-8007", r.recover(g, "chain/cg", compromised=[1]), two, r1)

        # I4
        thief = self.ring.composite("thief", ED25519)
        refused("rotate-by-unknown-key", "KW-8004", r.rotate(g, "chain/r1", signers=[
            (kw004.CONTROL, thief), (kw004.POSSESSION, r1.key)]))
        claimed = r.rotate(g, "chain/r1", signers=[(kw004.CONTROL, thief), (kw004.POSSESSION, r1.key)]).raw
        claimed["signatures"][0]["key_id"] = g.key.public.key_id
        refused("rotate-by-unknown-key-with-claimed-id", "KW-1005", claimed)
        other_suite = clone(r1.raw)
        other_suite["signatures"][0]["suite"] = P384
        refused("signature-names-other-suite", "KW-8004", other_suite)
        possession = (kw004.POSSESSION, r1.key)
        refused("control-signature-with-proof-context", "KW-1005", r.rotate(g, "chain/r1", signers=[
            (kw004.CONTROL, g.key, kw004.POSSESSION), possession]))
        refused("proof-with-control-context", "KW-1005", r.rotate(g, "chain/r1", signers=[
            (kw004.CONTROL, g.key), (kw004.POSSESSION, r1.key, kw004.CONTROL)]))
        cg = chain["cg"]
        refused("recovery-with-control-context", "KW-1005", r.recover(g, "chain/cg", signers=[
            (kw004.RECOVERY, g.recovery, kw004.CONTROL), (kw004.POSSESSION, cg.key)]))
        for slug, record, index in (("rotate-control", r1, 0), ("rotate-proof", r1, 1), ("recover-recovery", cg, 0),
                                    ("recover-proof", cg, 1), ("revoke", v, 0)):
            raw = clone(record.raw)
            raw["signatures"][index]["value"] = b64encode(flip(b64decode(raw["signatures"][index]["value"]), 60))
            refused("altered-signature-" + slug, "KW-1005", raw)
        short = clone(cg.raw)
        short["signatures"][0]["value"] = b64encode(b64decode(short["signatures"][0]["value"])[:-1])
        refused("recovery-signature-one-byte-short", "KW-1005", short)
        rebound = {**r1.raw, "issued_at": "2026-11-08T00:00:00Z"}
        refused("issued-at-changed-after-signing", "KW-1005", rebound)
        for index, slug in enumerate(("proof", "recovery")):
            raw = clone(g.raw)
            raw["signatures"][index]["value"] = b64encode(flip(b64decode(raw["signatures"][index]["value"]), 60))
            refused("altered-signature-genesis-" + slug, "KW-1005", raw, [], None, "NONE")

        # Bounds
        rows = [r.genesis("long")]
        for number in range(1, 32):
            rows.append(r.rotate(rows[-1], "long/r%d" % number))
        long = self.corpus.put("identities/long.json", carrier(*rows[:-1]))
        self.state("31-rotates", carrier(rows[-1]), [long], "ACTIVE", rows[-1])
        many = r.rotate(rows[-1], "long/r32")
        name = rows[0].identity_id
        self.state("32-rotates", carrier(rows[-1], many), [long], "ACTIVE", rows[-1], [(many, "KW-8007")])
        reset = r.recover(rows[-1], "long/c")
        again = r.rotate(reset, "long/after")
        assert again.identity_id == name
        self.state("rotate-again-after-recover", carrier(rows[-1], reset, again), [long], "ACTIVE", again)
        rows = [r.genesis("often")]
        for number in range(1, 8):
            rows.append(r.recover(rows[-1], "often/c%d" % number, number, reason="device-loss"))
        often = self.corpus.put("identities/often.json", carrier(*rows[:-1]))
        self.state("7-recovers", carrier(rows[-1]), [often], "ACTIVE", rows[-1])
        eighth = r.recover(rows[-1], "often/c8", 8)
        self.state("8-recovers", carrier(rows[-1], eighth), [often], "ACTIVE", rows[-1], [(eighth, "KW-8007")])
        last = r.revoke(rows[-1], "recovery")
        self.state("revoke-after-7-recovers", carrier(rows[-1], last), [often], "REVOKED", None)

    # --- carriers, sidecar, recovery files ---------------------------------------------------

    def carriers(self) -> None:
        records = [self.issuer_b, self.device_f]
        grant = capability(self.issuer_b, "bundled")
        done = receipt(self.device_f, [], "bundled", setter(
            "source_capability_digest", value=artifacts.content_digest("capability", grant)))
        full = {"format": "kw-receipt-bundle/2", "bundle_id": uuid4("bundle"), "created_at_unix": 1793966400,
                "origin_identity_id": self.device_f.identity_id,
                "identity_records": [x.raw for x in sorted(records, key=lambda x: x.identity_id)],
                "capabilities": [grant], "receipts": [done]}
        self.bundle = full
        empty = {**full, "identity_records": [], "capabilities": [], "receipts": []}
        small = {"format": "kw-identity-records/1", "identity_id": self.issuer_b.identity_id, "records": [{}]}
        for kind, base, lists in (("receipt-bundle", empty, ("identity_records", "capabilities", "receipts")),
                                  ("identity-records", small, ("records",))):
            def bad(slug: str, code: str, content: Any) -> None:
                self.corpus.add(kind, slug, content, [], code)

            def edited(slug: str, change: Edit) -> None:
                document = clone(base)
                change(document)
                bad(slug, "KW-5007", document)

            text = pretty(base)
            bad("empty-file", "KW-1001", b"")
            bad("top-level-array", "KW-1001", pretty([base]))
            bad("trailing-text", "KW-1001", text + b"x")
            nested = clone(base)
            nested[lists[-1]] = [{"a": 1}]
            bad("duplicate-inside-item", "KW-1001", pretty(nested).replace(b'"a": 1', b'"a": 1, "a": 1'))
            bad("minus-zero-inside-item", "KW-1001", pretty(nested).replace(b'"a": 1', b'"a": -0'))
            nested[lists[-1]] = [{"a": deep(29)}]
            deepest = json.dumps(nested).encode()
            nested[lists[-1]] = [{"a": deep(30)}]
            bad("depth-33", "KW-1001", json.dumps(nested).encode())
            limit = artifacts.CARRIER_LIMIT
            bad("size-over-limit", "KW-1001", text + b" " * (limit + 1 - len(text)))
            edited("format-missing", remover("format"))
            edited("format-old", lambda d: d.update(format=d["format"][:-1] + ("1" if kind == "receipt-bundle" else "0")))
            edited("format-number", setter("format", value=2))
            edited("extra-member", setter("comment", value="x"))
            for name in lists:
                slug = name.replace("_", "-")
                edited(slug + "-missing", remover(name))
                edited(slug + "-object", setter(name, value={}))
                edited(slug + "-item-string", setter(name, value=["{}"]))
                edited(slug + "-4097-items", setter(name, value=[{}] * 4097))
            if kind == "receipt-bundle":
                self.corpus.add(kind, "full", full, [])
                self.corpus.add(kind, "empty", empty, [])
                self.corpus.add(kind, "size-at-limit", text + b" " * (limit - len(text)), [])
                self.corpus.add(kind, "depth-32", deepest, [])
                self.corpus.add(kind, "4096-items", {**empty, "receipts": [{}] * 4096}, [])
                self.corpus.add(kind, "items-are-not-judged", {**empty, "receipts": [{"protocol": 1}]}, [])
                edited("bundle-id-uppercase", setter("bundle_id", value=uuid4("bundle").upper()))
                edited("created-at-negative", setter("created_at_unix", value=-1))
                edited("created-at-too-large", setter("created_at_unix", value=253402300800))
                edited("origin-missing", remover("origin_identity_id"))
            else:
                edited("records-empty", setter("records", value=[]))
                edited("identity-id-malformed", setter("identity_id", value="kwi2-x"))
                self.corpus.add(kind, "item-without-members", small, [], state="NONE", head=None,
                                issues=[{"record_digest": None, "code": "KW-1001"}], keys=[])

    def add_other(self, target: list[dict[str, Any]], folder: str, prefix: str, slug: str, content: Any,
                  error: str | None = None, **members: Any) -> None:
        name = "%s-%03d-%s" % (prefix, self.corpus.number(folder), slug)
        path = self.corpus.put("%s/%s.json" % (folder, name), content)
        entry = {"id": name, "file": path, **members, "expected": "INVALID" if error else "VALID"}
        if error:
            entry["error"] = error
        target.append(entry)

    def sidecars(self) -> None:
        def add(slug: str, content: Any, error: str | None = None, **members: Any) -> None:
            data = content if isinstance(content, bytes) else encoding.canonicalize(content)
            self.add_other(self.corpus.sidecar, "sidecar", "side2", slug, data, error, **members)

        device, issuer = binding(self.device_f), binding(self.issuer_b, "weave-issuer", "issuer")
        chains = sorted((self.device_f.raw, self.issuer_b.raw), key=lambda raw: raw["identity_id"])
        whole = [device, issuer, *chains]
        add("two-bindings", whole, bindings=2)
        add("top-level-object", {"items": whole}, "KW-1001")
        add("trailing-text", encoding.canonicalize(whole) + b"x", "KW-1001")
        add("element-of-other-protocol", whole + [capability(self.issuer_b)], "KW-1002")
        add("records-missing", [device, self.issuer_b.raw], "KW-1006")
        altered = clone(device)
        altered["signature"]["value"] = b64encode(flip(b64decode(altered["signature"]["value"]), 9))
        add("altered-binding", [altered, *chains], "KW-1005")

    def recovery_files(self) -> None:
        r = self.records
        g, r1, c = (self.chain[name] for name in ("g", "r1", "c"))

        def document(chain: list[Any], secret: bytes, label: str = "recovery", **members: Any) -> dict[str, Any]:
            raws = [x.raw if isinstance(x, Rec) else x for x in chain]
            public = {
                "format": recovery.FORMAT, "identity_id": raws[0]["identity_id"], "suite": SLH,
                "kdf": {"alg": "argon2id", "m_kib": 65536, "t": 3, "p": 4, "salt": b64encode(stream(label + "/salt", 16))},
                "aead": "xchacha20-poly1305", "nonce": b64encode(stream(label + "/nonce", 24)), "chain": raws, **members}
            return recovery.seal(public, PASSPHRASE, secret)

        def add(slug: str, content: Any, error: str | None = None, passphrase: str = PASSPHRASE, **members: Any) -> None:
            self.add_other(self.corpus.recovery, "recovery", "rec2", slug, content, error,
                           passphrase=passphrase, **members)

        def opens(slug: str, content: Any, last: Rec, passphrase: str = PASSPHRASE) -> None:
            add(slug, content, passphrase=passphrase, identity_id=last.identity_id, key_id=last.recovery.public.key_id)

        base = document([g], g.recovery.data)
        opens("genesis", base, g)
        opens("chain", document([g, r1, c], c.recovery.data), c)
        strong = self.strong
        opens("new-recovery-key", document(strong[:3], strong[2].recovery.data), strong[2])
        add("wrong-passphrase", base, "KW-4004", "TEST ONLY correct horsf")
        add("passphrase-with-newline", base, "KW-4004", PASSPHRASE + "\n")
        for slug, change in {
            "kdf-changed": setter("kdf", "t", value=4), "identity-changed": setter("identity_id", value=self.issuer_b.identity_id),
            "nonce-changed": lambda d: d.update(nonce=b64encode(flip(b64decode(d["nonce"]), 0))),
            "ciphertext-changed": lambda d: d.update(ciphertext=b64encode(flip(b64decode(d["ciphertext"]), 0))),
            "tag-changed": lambda d: d.update(ciphertext=b64encode(flip(b64decode(d["ciphertext"]), 111))),
            "chain-extended": lambda d: d["chain"].append(r1.raw),
        }.items():
            changed = clone(base)
            change(changed)
            add(slug, changed, "KW-4004")
        for slug, change, code in (
            ("format-missing", remover("format"), "KW-1001"), ("format-number", setter("format", value=1), "KW-1001"),
            ("format-other", setter("format", value="kw-recovery-key/2"), "KW-1002"),
            ("kdf-memory-low", setter("kdf", "m_kib", value=65535), "KW-1001"),
            ("kdf-memory-high", setter("kdf", "m_kib", value=524289), "KW-1001"),
            ("kdf-passes-low", setter("kdf", "t", value=2), "KW-1001"),
            ("kdf-passes-high", setter("kdf", "t", value=9), "KW-1001"),
            ("kdf-lanes-high", setter("kdf", "p", value=5), "KW-1001"),
            ("kdf-other", setter("kdf", "alg", value="argon2i"), "KW-1001"),
            ("suite-composite", setter("suite", value=P384), "KW-1001"),
            ("aead-other", setter("aead", value="aes-256-gcm"), "KW-1001"),
            ("extra-member", setter("comment", value="x"), "KW-1001"), ("chain-empty", setter("chain", value=[]), "KW-1001"),
            ("ciphertext-short", lambda d: d.update(ciphertext=b64encode(bytes(111))), "KW-1001"),
        ):
            changed = clone(base)
            change(changed)
            add(slug, changed, code)
        add("trailing-text", pretty(base) + b"x", "KW-1001")
        # Sealed correctly, but with content that must not be used
        add("secret-with-wrong-root", document([g], flip(g.recovery.data, 95)), "KW-8006")
        add("secret-of-other-key", document([g], self.ring.recovery("chain/recovery-spare").data), "KW-8004")
        add("old-recovery-key", document(strong[:3], strong[0].recovery.data), "KW-8004")
        add("identity-of-other-chain", document([g], g.recovery.data, identity_id=self.issuer_b.identity_id), "KW-8004")
        altered = clone(g.raw)
        altered["signatures"][0]["value"] = b64encode(flip(b64decode(altered["signatures"][0]["value"]), 7))
        add("chain-signature-altered", document([altered], g.recovery.data), "KW-1005")
        # The chain is exactly one ancestry in ascending order that ends at a recover or genesis
        first_bad, late_bad = clone(g.raw), clone(r1.raw)
        first_bad["signatures"][0]["value"] = altered["signatures"][0]["value"]
        late_bad["seq"] = "x"
        cg, vr = self.chain["cg"], self.chain["vr"]
        add("chain-genesis-twice", document([g, g], g.recovery.data), "KW-8007")
        add("chain-last-record-twice", document([g, r1, c, c], c.recovery.data), "KW-8007")
        add("chain-earlier-record-again", document([g, r1, c, g], c.recovery.data), "KW-8007")
        add("chain-descending", document([c, r1, g], c.recovery.data), "KW-8007")
        add("chain-with-branch", document([g, r1, cg], cg.recovery.data), "KW-8007")
        add("chain-ends-at-rotate", document([g, r1], g.recovery.data), "KW-8007")
        add("chain-rotate-after-recover", document([g, r1, c, self.chain["r3"]], c.recovery.data), "KW-8007")
        add("chain-ends-at-revoke", document([g, vr], g.recovery.data), "KW-8007")
        add("chain-signature-before-later-structure", document([first_bad, late_bad], g.recovery.data), "KW-1005")
        add("chain-structure-of-second-record", document([g, late_bad, c], c.recovery.data), "KW-1001")
        add("chain-order-before-signature", document([g, first_bad], g.recovery.data), "KW-8007")
        add("chain-with-gap", document([g, c], c.recovery.data), "KW-8007")
        add("chain-record-0-1-0", document([{**g.raw, "version": "0.1.0"}], g.recovery.data), "KW-1003")

    # --- vectors -----------------------------------------------------------------------------

    def vectors(self) -> dict[str, Any]:
        messages, digests, rows = [], [], []
        for entry in self.corpus.fixtures:
            kind = entry["kind"]
            if entry["expected"] == "VALID" and kind in artifacts.PROTOCOLS:
                if any(m["file"] == entry["file"] for m in messages):
                    continue
                document = json.loads(self.corpus.files[entry["file"]])

                def row(signer: str, purpose: str, message: bytes) -> None:
                    messages.append({"file": entry["file"], "signer": signer, "purpose": purpose,
                                     "message_sha256": hashlib.sha256(message).hexdigest()})

                row("signature", artifacts.PURPOSE[kind], artifacts.signer_message(document))
                for number in range(len(document.get("witnesses", []))):
                    row("witnesses/%d" % number, "receipt-witness", artifacts.receipt_draft(document))
                if kind in ("capability", "receipt"):
                    digests.append({"file": entry["file"], "content_digest": artifacts.content_digest(kind, document),
                                    "draft_digest": artifacts.receipt_draft_digest(document) if kind == "receipt" else None})
        for name, data in self.corpus.files.items():
            if name.startswith("identities/"):
                for index, raw in enumerate(json.loads(data)["records"]):
                    rows.append({"file": name, "index": index, "identity_id": raw["identity_id"],
                                 "record_digest": kw004.record_digest(raw),
                                 "message_sha256": hashlib.sha256(kw004.record_message(raw)).hexdigest()})
        message = b'{"a":1}'
        composite = [{"suite": suite, "purpose": purpose, "message": b64encode(message),
                      "prepared_sha256": hashlib.sha256(crypto.composite_message(
                          suite, crypto.context(purpose), message)).hexdigest()}
                     for suite in crypto.COMPOSITES for purpose in crypto.PURPOSES]
        p = crypto.ED25519_P
        encodings = [(value.hex(), False) for value in sorted(crypto.ED25519_REFUSED)]
        encodings += [(value[:31].hex() + "%02x" % (value[31] | 0x80), False) for value in sorted(crypto.ED25519_REFUSED)]
        encodings += [((p + n).to_bytes(32, "little").hex(), False) for n in (0, 1, 2, 18)]
        encodings += [((p - 2).to_bytes(32, "little").hex(), True), ((2).to_bytes(32, "little").hex(), True),
                      (self.issuer_b.key.public.data[1952:].hex(), True)]
        secrets = []

        def secret(suite: str, data: bytes, error: str | None, key: SecretKey | None = None) -> None:
            row = {"suite": suite, "secret_key": b64encode(data), "expected": "INVALID" if error else "VALID"}
            row.update({"error": error} if error else {"key_id": key.public.key_id})
            secrets.append(row)

        strong, small, slh = self.issuer_a.key, self.issuer_b.key, self.issuer_a.recovery
        for key in (strong, small, slh):
            secret(key.suite, key.data, None, key)
            secret(key.suite, key.data[:-1], "KW-8006")
            secret(key.suite, key.data + b"\0", "KW-8006")
        for position in (32, 36, 87, 95):  # fixed bytes of the ECPrivateKey
            secret(P384, flip(strong.data, position), "KW-8006")
        for scalar in (0, crypto.P384_ORDER, 2**384 - 1):
            secret(P384, SecretKey.encode_p384(strong.data[:32], scalar), "KW-8006")
        for scalar in (1, crypto.P384_ORDER - 1):
            data = SecretKey.encode_p384(strong.data[:32], scalar)
            secret(P384, data, None, SecretKey(P384, data))
        for position in (0, 48, 95):
            secret(SLH, flip(slh.data, position), "KW-8006")
        events = ledger.chain_events([
            ("device_initialized", '{"a":1}', 1793966400), ("note", '{"text":"\u00e9"}', 1793966401),
            ("before_epoch", "{}", -1), ("ledger_checkpoint_created", '{"seq":3}', 1793966402)])
        return {"format": "kw-contract-vectors/1", "messages": messages, "content_digests": digests, "records": rows,
                "composite_messages": composite,
                "ed25519_encodings": [{"encoding": value, "accepted": accepted} for value, accepted in encodings],
                "secret_encodings": secrets, "events": events}

    def build(self) -> dict[str, bytes]:
        self.capabilities()
        self.receipts()
        self.checkpoints()
        self.bindings()
        self.identity_states()
        self.carriers()
        self.sidecars()
        self.recovery_files()
        corpus = self.corpus
        corpus.put("vectors.json", self.vectors())
        corpus.put("test-keys.json", self.ring.document())
        for name, items in (("manifest.json", corpus.fixtures), ("key-states.json", corpus.key_states),
                            ("recovery-cases.json", corpus.recovery), ("sidecar-cases.json", corpus.sidecar)):
            form, member = validator.FORMATS[name]
            corpus.put(name, {"format": form, member: items})
        return corpus.files


def destination(path: Path, force: bool) -> Path:
    """The only place that decides whether a directory may be written to."""
    target = path.resolve()
    for frozen in FROZEN:
        if target == frozen.resolve() or frozen.resolve() in target.parents or target in frozen.resolve().parents:
            raise SystemExit("error: %s is or contains a frozen corpus" % target)
    if (target / "cases.json").exists():
        raise SystemExit("error: %s holds a 0.1 corpus" % target)
    existing = [p.name for p in target.iterdir() if p.name not in ("README.md", ".gitattributes")] if target.is_dir() else []
    if existing and not force:
        raise SystemExit("error: %s is not empty; use --force to replace the corpus" % target)
    if existing and not (target / "manifest.json").is_file():
        raise SystemExit("error: %s holds something that is no 0.2 corpus" % target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--force", action="store_true", help="replace an existing 0.2 corpus")
    parser.add_argument("--slh-cache", type=Path, help="directory for the slow deterministic SLH-DSA signatures")
    args = parser.parse_args(argv)
    target = destination(args.out, args.force)
    if args.slh_cache:
        args.slh_cache.mkdir(parents=True, exist_ok=True)
    files = Builder(args.slh_cache).build()
    with tempfile.TemporaryDirectory() as folder:
        staging = Path(folder)
        for name, data in files.items():
            (staging / name).parent.mkdir(parents=True, exist_ok=True)
            (staging / name).write_bytes(data)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = validator.run_corpus(staging)
        print(output.getvalue(), end="")
        if status:
            print("error: expectations and validator disagree; nothing written", file=sys.stderr)
            return 1
        # Replace only what a corpus consists of; README.md and .gitattributes stay.
        target.mkdir(parents=True, exist_ok=True)
        tops = {name.split("/")[0] for name in files}
        for top in tops:
            old = target / top
            if old.is_dir():
                shutil.rmtree(old)
            elif old.exists():
                old.unlink()
            source = staging / top
            shutil.copytree(source, old) if source.is_dir() else shutil.copyfile(source, old)
    print("%d files, %d bytes in %s" % (len(files), sum(map(len, files.values())), target))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
