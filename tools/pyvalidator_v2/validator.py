#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""KW-VALIDATION 2: independent Python validator for protocol generation 0.2.

Usage::

    python3 tools/pyvalidator_v2/validator.py --corpus fixtures/contract-0.2
    python3 tools/pyvalidator_v2/validator.py --kind capability --identities a.json FILE

Exit status: 0 everything as expected (or the file is valid), 1 a mismatch or an invalid
file, 2 unusable input, including a corpus with no cases.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import artifacts
import crypto
import encoding
import ledger
import recovery
from errors import KwError
from identity import Registry, record_digest, record_message

FORMATS = {
    "manifest.json": ("kw-fixture-manifest/2", "fixtures"),
    "key-states.json": ("kw-key-state-fixtures/1", "cases"),
    "recovery-cases.json": ("kw-recovery-fixtures/1", "cases"),
    "sidecar-cases.json": ("kw-sidecar-fixtures/1", "cases"),
}
ARTIFACT_KINDS = tuple(artifacts.PROTOCOLS)
FIXTURE_KINDS = ARTIFACT_KINDS + ("identity-records", "receipt-bundle")


class CorpusError(Exception):
    """The corpus itself is unusable."""


def load_identities(registry: Registry, paths: list[Path], policy: crypto.Policy) -> list[dict[str, Any]]:
    issues = []
    for path in paths:
        carrier = artifacts.open_carrier("identity-records", path.read_bytes())
        issues += registry.import_records(carrier["identity_id"], carrier["records"], policy)
    return issues


def judge(kind: str, raw: bytes, registry: Registry, policy: crypto.Policy, usage: str) -> dict[str, Any]:
    """Outcome of one fixture, with the member names of the manifest."""
    try:
        if kind == "receipt-bundle":
            artifacts.open_carrier(kind, raw)
        elif kind == "identity-records":
            carrier = artifacts.open_carrier(kind, raw)
            name = carrier["identity_id"]
            issues = registry.import_records(name, carrier["records"], policy)
            known = registry.identities.get(name)
            state, head = known.state() if known else ("NONE", None)
            return {"expected": "STATE", "state": state, "head": head, "issues": issues}
        else:
            artifacts.validate_artifact(kind, raw, registry, policy, usage)
    except KwError as exc:
        return {"expected": "INVALID", "error": exc.code}
    return {"expected": "VALID"}


def _load(corpus: Path, name: str) -> list[dict[str, Any]]:
    form, member = FORMATS[name]
    try:
        document = encoding.parse_strict((corpus / name).read_bytes(), 1 << 26)
    except (OSError, KwError) as exc:
        raise CorpusError("%s: %s" % (name, exc)) from exc
    if document.get("format") != form or set(document) != {"format", member}:
        raise CorpusError("%s: not %s" % (name, form))
    cases = document[member]
    if not isinstance(cases, list) or not cases:
        raise CorpusError("%s: no cases" % name)
    ids = [case.get("id") for case in cases]
    if len(set(ids)) != len(ids):
        raise CorpusError("%s: repeated id" % name)
    return cases


def _resolve(corpus: Path, name: str) -> Path:
    path = (corpus / name).resolve()
    if corpus.resolve() not in path.parents:
        raise CorpusError("path leaves the corpus: %r" % name)
    return path


_BASE = {"id", "kind", "file", "identities", "forbid", "usage", "expected"}
_MEMBERS = {"VALID": _BASE, "INVALID": _BASE | {"error"}, "STATE": _BASE | {"state", "head", "issues"}}


def run_manifest_case(corpus: Path, case: dict[str, Any]) -> tuple[dict[str, Any], Registry]:
    if set(case) != _MEMBERS.get(case.get("expected", "")) or case["kind"] not in FIXTURE_KINDS:
        raise CorpusError("malformed fixture entry %r" % case.get("id"))
    if case["usage"] not in ("New", "History"):
        raise CorpusError("usage of %r" % case["id"])
    registry, policy = Registry(), crypto.Policy()
    load_identities(registry, [_resolve(corpus, name) for name in case["identities"]], policy)
    for suite in case["forbid"]:
        policy.tighten(suite)
    raw = _resolve(corpus, case["file"]).read_bytes()
    return judge(case["kind"], raw, registry, policy, case["usage"]), registry


def check_vectors(corpus: Path) -> list[tuple[str, bool]]:
    try:
        document = encoding.parse_strict((corpus / "vectors.json").read_bytes(), 1 << 26)
    except (OSError, KwError) as exc:
        raise CorpusError("vectors.json: %s" % exc) from exc
    if document.pop("format", None) != "kw-contract-vectors/1":
        raise CorpusError("vectors.json: format")
    results: list[tuple[str, bool]] = []

    def load(name: str) -> dict[str, Any]:
        return encoding.parse_strict(_resolve(corpus, name).read_bytes(), 1 << 26)

    for item in document["messages"]:
        artifact = load(item["file"])
        message = (artifacts.signer_message if item["signer"] == "signature" else artifacts.receipt_draft)(artifact)
        results.append((item["file"], hashlib.sha256(message).hexdigest() == item["message_sha256"]))
    for item in document["content_digests"]:
        artifact, kind = load(item["file"]), "receipt" if item["draft_digest"] else "capability"
        good = artifacts.content_digest(kind, artifact) == item["content_digest"]
        if kind == "receipt":
            good = good and artifacts.receipt_draft_digest(artifact) == item["draft_digest"]
        results.append((item["file"], good))
    for item in document["records"]:
        record = load(item["file"])["records"][item["index"]]
        results.append((item["file"], (
            record["identity_id"], record_digest(record), hashlib.sha256(record_message(record)).hexdigest()
        ) == (item["identity_id"], item["record_digest"], item["message_sha256"])))
    for item in document["composite_messages"]:
        prepared = crypto.composite_message(
            item["suite"], crypto.context(item["purpose"]), encoding.b64decode(item["message"]))
        results.append((item["purpose"], hashlib.sha256(prepared).hexdigest() == item["prepared_sha256"]))
    for item in document["ed25519_encodings"]:
        accepted = crypto.ed25519_encoding_ok(bytes.fromhex(item["encoding"]))
        results.append((item["encoding"], accepted is item["accepted"]))
    for number, item in enumerate(document["secret_encodings"]):
        try:
            key = crypto.SecretKey(item["suite"], encoding.b64decode(item["secret_key"]))
            got = ("VALID", key.public.key_id)
        except KwError as exc:
            got = ("INVALID", exc.code)
        results.append(("secret %d" % number, got == (item["expected"], item.get("key_id") or item.get("error"))))
    events = document["events"]
    again = ledger.chain_events([(e["kind"], e["payload_json"], e["created_at_unix"]) for e in events])
    results.append(("events", bool(events) and again == events))
    for name in document:
        if not document[name]:
            raise CorpusError("vectors.json: %s is empty" % name)
    return results


def run_corpus(corpus: Path, verbose: bool = False) -> int:
    failures = total = 0

    def report(name: str, expected: Any, got: Any) -> None:
        nonlocal failures, total
        total += 1
        if expected != got:
            failures += 1
            print("MISMATCH %s\n  expected %s\n  got      %s" % (name, expected, got))
        elif verbose:
            print("ok %s" % name)

    states = {case["id"]: case["keys"] for case in _load(corpus, "key-states.json")}
    for case in _load(corpus, "manifest.json"):
        got, registry = run_manifest_case(corpus, case)
        report(case["id"], {name: case[name] for name in case if name not in _BASE - {"expected"}}, got)
        if case["id"] in states:
            carrier = artifacts.open_carrier("identity-records", (corpus / case["file"]).read_bytes())
            known = registry.identities.get(carrier["identity_id"])
            report(case["id"] + " keys", states.pop(case["id"]), known.key_states() if known else [])
    if states:
        raise CorpusError("key states without fixture: %s" % sorted(states))
    for case in _load(corpus, "recovery-cases.json"):
        try:
            key, identity = recovery.open_file(_resolve(corpus, case["file"]).read_bytes(), case["passphrase"])
            outcome = {"expected": "VALID", "identity_id": identity.identity_id, "key_id": key.public.key_id}
        except KwError as exc:
            outcome = {"expected": "INVALID", "error": exc.code}
        report(case["id"], {n: v for n, v in case.items() if n not in ("id", "file", "passphrase")}, outcome)
    for case in _load(corpus, "sidecar-cases.json"):
        try:
            count = artifacts.check_sidecar(_resolve(corpus, case["file"]).read_bytes())
            outcome = {"expected": "VALID", "bindings": count}
        except KwError as exc:
            outcome = {"expected": "INVALID", "error": exc.code}
        report(case["id"], {n: v for n, v in case.items() if n not in ("id", "file")}, outcome)
    for name, good in check_vectors(corpus):
        report("vector " + name, True, good)
    print("%d checks, %d mismatches" % (total, failures))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", type=Path, metavar="DIR", help="check every case of a fixture corpus")
    parser.add_argument("--kind", choices=FIXTURE_KINDS, help="kind of FILE")
    parser.add_argument("--identities", type=Path, action="append", default=[], metavar="FILE")
    parser.add_argument("--forbid", action="append", default=[], choices=crypto.SUITES, metavar="SUITE")
    parser.add_argument("--usage", choices=("New", "History"), default="New")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("file", type=Path, nargs="?")
    args = parser.parse_args(argv)
    if (args.corpus is None) == (args.file is None) or (args.file is not None and args.kind is None):
        parser.error("give either --corpus DIR or --kind KIND FILE")
    try:
        if args.corpus is not None:
            return run_corpus(args.corpus, args.verbose)
        registry, policy = Registry(), crypto.Policy()
        for issue in load_identities(registry, args.identities, policy):
            print("identity record refused: %s" % issue, file=sys.stderr)
        for suite in args.forbid:
            policy.tighten(suite)
        outcome = judge(args.kind, args.file.read_bytes(), registry, policy, args.usage)
    except (CorpusError, KwError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print(encoding.canonicalize(outcome).decode("utf-8"))
    return 1 if outcome["expected"] == "INVALID" or outcome.get("issues") else 0


if __name__ == "__main__":
    raise SystemExit(main())
