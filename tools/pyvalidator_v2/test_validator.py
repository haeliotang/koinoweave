#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Tests of what the corpus cannot express, and of the checking tools themselves.

Usage: python3 tools/pyvalidator_v2/test_validator.py
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))

import artifacts
import crypto
import encoding
import generate_corpus
import ledger
import validator
from corpus_tools import KeyRing, checkpoint, digest, pretty
from errors import KwError
from identity import Registry, record_digest

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
CORPUS = FIXTURES / "contract-0.2"
CHAIN = CORPUS / "identities" / "chain"


def load(path: Path) -> Any:
    return json.loads(path.read_text("utf-8"))


class Case(unittest.TestCase):
    def refused(self, code: str, call: Any, *args: Any) -> None:
        with self.assertRaises(KwError) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)


class Encoding(Case):
    def test_canonical_vectors_of_0_1(self) -> None:
        vectors = load(FIXTURES / "contract" / "canonicalization.json")["vectors"]
        self.assertGreater(len(vectors), 0)
        for vector in vectors:
            data = encoding.canonicalize(vector["value"])
            self.assertEqual(data.decode("utf-8"), vector["canonical"], vector["id"])
            self.assertEqual("sha256:" + hashlib.sha256(data).hexdigest(), vector["canonical_sha256"])
            self.assertEqual(encoding.canonicalize(encoding.parse_strict(data, 1 << 20, type(vector["value"]))), data)

    def test_kw_1004_in_memory(self) -> None:
        nested: list[Any] = []
        for _ in range(100000):
            nested = [nested]
        for value in ("\ud800", {"\udc00": 1}, 1.0, float("nan"), 2**64, -(2**63) - 1, {1: 2}, b"x", (1,), nested):
            self.refused("KW-1004", encoding.canonicalize, value)
        for value in (2**64 - 1, -(2**63), "\U0010ffff"):
            encoding.canonicalize(value)

    def test_timestamp_order(self) -> None:
        parse = encoding.parse_timestamp
        self.assertEqual(parse("2026-01-01T00:00:00Z"), parse("2026-01-01T00:00:00.000Z"))
        self.assertLess(parse("2026-01-01T00:00:00.000000001Z"), parse("2026-01-01T00:00:00.1Z"))
        self.assertLess(parse("2026-01-01T00:00:00.999999999Z"), parse("2026-01-01T00:00:01Z"))


class DocumentedValues(Case):
    """The check values printed in docs/protocols."""

    def test_digest_prefixes(self) -> None:
        for prefix, expected in {
            "capability": "544b0f365d279356c9b4142a18ce9d324997f71c0476e74725c09ee49c2e5f35",
            "receipt": "cac4636c47a05ff44176ef212446f0e756bd5e312d50bc9e051c7a9932a87127",
            "identity-record": "0e44c7a216e59d54ce06f18ae97408271a6f86fbd2f1264133d1078b2ef51ce8",
            "identity-id": "e059f5ad19dc7ebf7107c3fd2fc595a021903adcbb6d14dca1fdd8593549192b",
        }.items():
            self.assertEqual(crypto.sha256(b"koinoweave/2/" + prefix.encode() + b"\n", b'{"a":1}'), expected)

    def test_key_ids(self) -> None:
        key = crypto.PublicKey(crypto.SLH, bytes(range(48)))
        self.assertEqual(key.key_id, "kwk2-2ecea5365041c6f35cf40f657fe95985ee48dfb712880d33316e53e7d15f2f41")
        self.assertEqual(key.component_digests, ("99da191a153e2dc1ea7d207ec816e6bb50efdcff22ac0c85b0c9b6c3547013d4",))
        self.assertEqual(artifacts.wr_key_id(bytes(range(32))), "ed25519:630dcd2966c4336691125448bbb25b4f")

    def test_composite_message(self) -> None:
        for suite, size, expected in (
            (crypto.P384, 159, "27e9fb5b685812e7e742949d72c20b19e9081432e951dbe364d7359a66e6cd0d"),
            (crypto.ED25519, 156, "992f0660c0ddce5e36dab9b0cfd118e819b1d6bff97bf6bd0cd166ed7ab97333"),
        ):
            message = crypto.composite_message(suite, crypto.context("capability-issue"), b'{"a":1}')
            self.assertEqual((len(message), hashlib.sha256(message).hexdigest()), (size, expected))


class Crypto(Case):
    def test_policy_table(self) -> None:
        expected = {"Preferred": (True, True), "Allowed": (True, True), "HistoryOnly": (False, True), "Forbidden": (False, False)}
        for purpose, vouched in (("receipt-execute", False), ("identity-control", True)):
            for status, row in expected.items():
                policy = crypto.Policy()
                policy.tighten(crypto.P384, status, purpose)
                got = tuple(policy.permits(crypto.P384, purpose, u) for u in ("New", "History", "VouchedHistory"))
                self.assertEqual(got, (*row, vouched))
                self.assertTrue(policy.permits(crypto.P384, "receipt-witness", "New"))

    def test_vouched_history_needs_a_pair_that_could_ever_sign(self) -> None:
        for forbid in ((), crypto.SUITES):
            policy = crypto.Policy()
            for suite in forbid:
                policy.tighten(suite)
            self.assertEqual({(s, p) for s in crypto.SUITES for p in crypto.PURPOSES if policy.permits(s, p, "VouchedHistory")}, {
                (crypto.P384, "identity-control"), (crypto.P384, "identity-proof-of-possession"),
                (crypto.ED25519, "identity-control"), (crypto.ED25519, "identity-proof-of-possession"),
                (crypto.SLH, "identity-recovery")})

    def test_policy_file_of_the_rust_code(self) -> None:
        document = load(FIXTURES.parent / "security" / "crypto-policy.json")
        policy, names = crypto.Policy(), {"preferred": "Preferred", "allowed": "Allowed", "forbidden": "Forbidden"}
        rows = {(e["suite"], e["purpose"]): e for e in document["entries"]}
        self.assertEqual(set(rows), {(s, p) for s in crypto.SUITES for p in crypto.PURPOSES})
        self.assertEqual(len(rows), len(document["entries"]))
        for (suite, purpose), row in rows.items():
            self.assertEqual(names[row["status"]], policy.status(suite, purpose))
            self.assertEqual(row["verify_vouched_history"], policy.permits(suite, purpose, "VouchedHistory"))

    def test_policy_never_loosens(self) -> None:
        policy = crypto.Policy()
        policy.tighten(crypto.ED25519)
        for status in ("HistoryOnly", "Allowed", "Preferred"):
            policy.tighten(crypto.ED25519, status)
        self.assertFalse(policy.permits(crypto.ED25519, "receipt-execute", "History"))
        policy = crypto.Policy()
        self.assertFalse(policy.permits(crypto.SLH, "capability-issue", "History"))
        self.assertFalse(policy.permits(crypto.P384, "identity-recovery", "History"))

    def test_history_only_artifact(self) -> None:
        manifest = load(CORPUS / "manifest.json")["fixtures"]
        case = next(c for c in manifest if c["id"].startswith("cap2-positive") and c["id"].endswith("-ed25519"))
        for status, usage, expected in (("HistoryOnly", "New", "KW-8002"), ("HistoryOnly", "History", None)):
            registry, policy = Registry(), crypto.Policy()
            validator.load_identities(registry, [CORPUS / name for name in case["identities"]], policy)
            policy.tighten(crypto.ED25519, status)
            outcome = validator.judge("capability", (CORPUS / case["file"]).read_bytes(), registry, policy, usage)
            self.assertEqual(outcome.get("error"), expected)

    def test_der_round_trip(self) -> None:
        rng, n = random.Random(1), crypto.P384_ORDER
        values = [1, 127, 128, 255, 256, n - 1, n // 2] + [rng.randrange(1, n) >> rng.randrange(0, 380) or 1 for _ in range(200)]
        for r, s in zip(values, reversed(values)):
            encoded = crypto.der_encode(r, s)
            self.assertEqual(crypto.der_decode(encoded), (r, s))
            for position in range(len(encoded)):
                self.assertIsNone(crypto.der_decode(encoded[:position]))
        for data in (b"", b"\x30\x00", b"\x30\x06\x02\x01\x01\x02\x01\x80", b"\x30\x07\x02\x02\x00\x01\x02\x01\x01"):
            self.assertIsNone(crypto.der_decode(data))

    def test_key_round_trip(self) -> None:
        ring = KeyRing()
        for key in (ring.composite("t-p384", crypto.P384), ring.composite("t-ed", crypto.ED25519), ring.recovery("t-slh")):
            again = crypto.SecretKey(key.suite, key.data)
            self.assertEqual(again.public, key.public)
            purpose = "identity-recovery" if key.suite == crypto.SLH else "identity-control"
            signature = again.sign(purpose, b"m")
            key.public.verify(purpose, b"m", signature)
            self.refused("KW-1005", key.public.verify, "receipt-execute", b"m", signature)


class ArrivalOrder(Case):
    """Every parent-closed order of a set gives one state, one head and the same key states."""

    def orders(self, parents: dict[str, str | None], done: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
        if len(done) == len(parents):
            yield done
        for name in parents:
            if name not in done and (parents[name] is None or parents[name] in done):
                yield from self.orders(parents, done + (name,))

    def test_all_orders(self) -> None:
        for names, state, head in (
            ("g r1 rx ry c r3", "ACTIVE", "r3"), ("g r1 rx ry", "CONFLICT", None), ("g cg k2 c8 vr", "REVOKED", None),
            ("g v cg c2 r1", "ACTIVE", "c2"), ("g r1 c r3 vc c-after", "ACTIVE", "c-after"), ("g r1 c vc rx", "STOPPED", "vc"),
        ):
            raws = {name: load(CHAIN / (name + ".json"))["records"][0] for name in names.split()}
            digests = {record_digest(raw): name for name, raw in raws.items()}
            parents = {name: digests.get(raw["previous_digest"]) for name, raw in raws.items()}
            results, count = set(), 0
            for order in self.orders(parents):
                registry, count = Registry(), count + 1
                for name in order:
                    identity = raws[name]["identity_id"]
                    self.assertEqual(registry.import_records(identity, [raws[name]], crypto.Policy()), [])
                known = registry.identities[identity]
                results.add((*known.state(), json.dumps(known.key_states())))
            self.assertGreater(count, 1)
            self.assertEqual(len(results), 1, names)
            got_state, got_head, _ = results.pop()
            self.assertEqual((got_state, digests.get(got_head)), (state, head))


class Ledger(Case):
    def test_exported_checkpoint(self) -> None:
        records = generate_corpus.Records(KeyRing())
        # Only the key matters here, so the genesis is taken from the corpus and re-labelled.
        raw = load(CORPUS / "identities" / "issuer-b.json")["records"][0]
        key = records.ring.composite("issuer-b/key-0", crypto.ED25519)
        signer = generate_corpus.Rec(raw, key, key, 0)
        registry = Registry()
        self.assertEqual(registry.import_records(raw["identity_id"], [raw], crypto.Policy()), [])
        hashes = [event["hash"] for event in ledger.chain_events([("a", "{}", 1), ("b", "{}", 2), ("c", "{}", 3)])]

        def check(first: str, seq: int, head: str, **changes: Any) -> str:
            document = checkpoint(signer, first_event_hash=first, seq=seq, head_hash=head)
            return ledger.check_exported(pretty({**document, **changes}), hashes, registry, crypto.Policy())

        self.assertEqual(check(hashes[0], 2, hashes[1]), "MATCH")
        self.assertEqual(check(digest("other"), 2, hashes[1]), "OTHER_LEDGER")
        self.refused("KW-4006", check, hashes[0], 2, hashes[2])
        self.refused("KW-4006", check, hashes[0], 4, hashes[2])
        self.refused("KW-1001", check, hashes[0], 0, hashes[0])
        with self.assertRaises(KwError) as caught:
            check(hashes[0], 2, hashes[1], created_at="2026-01-01T00:00:00Z")
        self.assertEqual((caught.exception.code, caught.exception.detail), ("KW-4006", "MISMATCH: KW-1005"))

        # A signature that cannot be judged is no mismatch and no success, whatever the hashes say.
        def unjudged(code: str, registry: Registry, policy: crypto.Policy, **signature: Any) -> None:
            for head in hashes[1], hashes[2]:
                document = checkpoint(signer, first_event_hash=hashes[0], seq=2, head_hash=head)
                document["signature"].update(signature)
                with self.assertRaises(KwError) as caught:
                    ledger.check_exported(pretty(document), hashes, registry, policy)
                self.assertEqual((caught.exception.code, caught.exception.detail), (code, "NOT_VERIFIABLE"))

        unjudged("KW-1006", Registry(), crypto.Policy())
        unjudged("KW-1006", registry, crypto.Policy(), key_epoch=1)
        unjudged("KW-8001", registry, crypto.Policy(), suite="id-NEW-SUITE")
        forbidding = crypto.Policy()
        for suite in crypto.SUITES:
            forbidding.tighten(suite)
        unjudged("KW-8002", registry, forbidding)


class Bundle(Case):
    def test_import_reports_and_continues(self) -> None:
        raw = next((CORPUS / "receipt-bundle" / "positive").glob("*-full.json")).read_bytes()
        bundle = json.loads(raw)
        registry = Registry()
        issues = artifacts.import_bundle(raw, registry, crypto.Policy())
        self.assertEqual([code for _, _, code in issues], ["KW-1006"] * 4)
        self.assertEqual(registry.identities, {})  # a bundle never pins
        for record in bundle["identity_records"]:
            registry.import_records(record["identity_id"], [record], crypto.Policy())
        self.assertEqual(artifacts.import_bundle(raw, registry, crypto.Policy()), [])
        bundle["capabilities"].insert(0, {"protocol": 1})
        self.assertEqual(artifacts.import_bundle(pretty(bundle), registry, crypto.Policy()),
                         [("capabilities", 0, "KW-1001")])


class Tools(Case):
    def small_corpus(self, folder: str) -> Path:
        """The corpus with a handful of manifest entries."""
        target = Path(folder) / "corpus"
        shutil.copytree(CORPUS, target)
        manifest = load(target / "manifest.json")
        manifest["fixtures"] = [f for f in manifest["fixtures"] if f["kind"] == "ledger-checkpoint"][:12]
        (target / "manifest.json").write_bytes(pretty(manifest))
        for name in ("recovery-cases.json", "sidecar-cases.json"):
            document = load(target / name)
            document["cases"] = document["cases"][-1:]
            (target / name).write_bytes(pretty(document))
        states = load(target / "key-states.json")
        (target / "key-states.json").write_bytes(pretty({**states, "cases": [{"id": "none", "keys": []}]}))
        return target

    def run_quietly(self, corpus: Path) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return validator.main(["--corpus", str(corpus)])

    def test_check_mode_fails_when_it_must(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            corpus = self.small_corpus(folder)
            self.assertEqual(self.run_quietly(corpus), 2)  # key states without a fixture
            states = load(CORPUS / "key-states.json")
            manifest = load(corpus / "manifest.json")
            wanted = next(f for f in load(CORPUS / "manifest.json")["fixtures"] if f["id"] == states["cases"][0]["id"])
            manifest["fixtures"].append(wanted)
            states["cases"] = states["cases"][:1]
            (corpus / "manifest.json").write_bytes(pretty(manifest))
            (corpus / "key-states.json").write_bytes(pretty(states))
            self.assertEqual(self.run_quietly(corpus), 0)

            def broken(name: str, change: Any, status: int) -> None:
                original = (corpus / name).read_bytes()
                document = json.loads(original)
                change(document)
                (corpus / name).write_bytes(pretty(document))
                self.assertEqual(self.run_quietly(corpus), status, name)
                (corpus / name).write_bytes(original)

            broken("manifest.json", lambda d: d["fixtures"].clear(), 2)
            broken("manifest.json", lambda d: d["fixtures"].append(d["fixtures"][0]), 2)
            broken("manifest.json", lambda d: d["fixtures"][0].update(file="../../x"), 2)
            broken("manifest.json", lambda d: d["fixtures"][0].update(note="x"), 2)
            broken("manifest.json", lambda d: d["fixtures"][0].update(expected="INVALID", error="KW-1005"), 1)
            broken("manifest.json", lambda d: d["fixtures"][-1].update(state="CONFLICT"), 1)
            broken("key-states.json", lambda d: d["cases"][0]["keys"][0].update(state="retired"), 1)
            broken("recovery-cases.json", lambda d: d["cases"].clear(), 2)
            broken("recovery-cases.json", lambda d: d["cases"][0].update(error="KW-1002"), 1)
            broken("sidecar-cases.json", lambda d: d["cases"][0].update(error="KW-1002"), 1)
            broken("vectors.json", lambda d: d["events"][1].update(hash=digest("x")), 1)
            broken("vectors.json", lambda d: d["messages"][0].update(message_sha256="0" * 64), 1)
            broken("vectors.json", lambda d: d["messages"].clear(), 2)

    def test_generator_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            occupied, fresh = Path(folder) / "occupied", Path(folder) / "fresh"
            occupied.mkdir()
            (occupied / "notes.txt").write_text("mine")
            link = Path(folder) / "link"
            link.symlink_to(FIXTURES / "contract")
            for target, force in (
                (FIXTURES / "contract", True), (FIXTURES / "contract" / "positive", True), (FIXTURES, True), (link, True),
                (FIXTURES / "weave-record" / "j2", True), (CORPUS, False), (occupied, False), (occupied, True),
            ):
                with self.assertRaises(SystemExit) as caught:
                    generate_corpus.destination(target, force)
                self.assertIn("error", str(caught.exception.code))
            self.assertEqual(generate_corpus.destination(fresh, False), fresh.resolve())
            self.assertEqual(generate_corpus.destination(CORPUS, True), CORPUS)


if __name__ == "__main__":
    unittest.main()
