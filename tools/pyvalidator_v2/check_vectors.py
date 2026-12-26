#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Run the published RFC 10073, ACVP and Wycheproof vectors against crypto.py.

Usage: python3 -I tools/pyvalidator_v2/check_vectors.py DIR
Exit status: 0 all agree, 1 a disagreement, 2 a file is missing or has no cases.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto


def _rfc10073(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    message, ctx = base64.b64decode(document["m"]), base64.b64decode(document["ctx"])
    for test in document["tests"]:
        suite = test["tcId"]
        if suite not in crypto.COMPOSITE:
            continue
        public = base64.b64decode(test["pk"])
        plain, bound = base64.b64decode(test["s"]), base64.b64decode(test["sWithContext"])
        yield suite + " public key from secret", True, (
            crypto.SecretKey(suite, base64.b64decode(test["sk"])).public.data == public)
        yield suite, True, crypto.raw_verify(suite, public, b"", message, plain)
        yield suite + " with context", True, crypto.raw_verify(suite, public, ctx, message, bound)
        yield suite + " context dropped", False, crypto.raw_verify(suite, public, b"", message, bound)
        yield suite + " context added", False, crypto.raw_verify(suite, public, ctx, message, plain)
        yield suite + " other message", False, crypto.raw_verify(suite, public, b"", message + b"x", plain)
        split = crypto.COMPOSITE[suite][2]
        for position in (0, split - 1, split + 8, len(plain) - 1):
            broken = bytearray(plain)
            broken[position] ^= 1
            yield "%s bit flip at %d" % (suite, position), False, crypto.raw_verify(
                suite, public, b"", message, bytes(broken))
        mixed = plain[:split] + bound[split:]
        yield suite + " halves of two contexts", False, crypto.raw_verify(suite, public, b"", message, mixed)


def _acvp_mldsa(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    suites = {"ML-DSA-65": crypto.ED25519, "ML-DSA-87": crypto.P384}
    for group in document["testGroups"]:
        for test in group["tests"]:
            args = [bytes.fromhex(test[name]) for name in ("pk", "message", "signature", "context")]
            yield str(test["tcId"]), test["testPassed"], crypto._mldsa_verify(suites[group["parameterSet"]], *args)


def _acvp_slh_verify(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    for group in document["testGroups"]:
        for test in group["tests"]:
            args = [bytes.fromhex(test[name]) for name in ("pk", "context", "message", "signature")]
            yield str(test["tcId"]), test["testPassed"], crypto.raw_verify(crypto.SLH, *args)


def _acvp_slh_keygen(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    for group in document["testGroups"]:
        for test in group["tests"]:
            key = crypto.SecretKey(crypto.SLH, bytes.fromhex(test["sk"]))
            yield str(test["tcId"]), True, key.public.data == bytes.fromhex(test["pk"])


def _valid(test: dict[str, Any]) -> bool:
    return {"valid": True, "invalid": False}[test["result"]]


def _wycheproof_mldsa(suite: str) -> Any:
    def run(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
        for group in document["testGroups"]:
            for test in group["tests"]:
                got = crypto._mldsa_verify(
                    suite, bytes.fromhex(group["publicKey"]), bytes.fromhex(test["msg"]),
                    bytes.fromhex(test["sig"]), bytes.fromhex(test.get("ctx", "")))
                yield str(test["tcId"]), _valid(test), got
    return run


def _wycheproof_ecdsa(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    for group in document["testGroups"]:
        public = bytes.fromhex(group["publicKey"]["uncompressed"])
        for test in group["tests"]:
            got = crypto._ecdsa_verify(public, bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"]))
            yield str(test["tcId"]), _valid(test), got


def _wycheproof_ed25519(document: dict[str, Any]) -> Iterator[tuple[str, bool, bool]]:
    for group in document["testGroups"]:
        public = bytes.fromhex(group["publicKey"]["pk"])
        for test in group["tests"]:
            got = crypto.ed25519_verify(public, bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"]))
            expected = test["result"] == "valid"
            if test["result"] == "acceptable":
                # Wycheproof leaves these to the implementation. signatures-0.2.md section 5 refuses
                # small-order keys by their encoding and does not refuse mixed-order keys.
                expected = {"SmallOrderPublicKey": False, "MixedOrderPublicKey": True}[test["flags"][0]]
            yield str(test["tcId"]), expected, got


FILES = {
    "rfc10073-composite.json": _rfc10073,
    "acvp-mldsa-sigver.json": _acvp_mldsa,
    "acvp-slhdsa-sha2-192s-keygen.json": _acvp_slh_keygen,
    "acvp-slhdsa-sha2-192s-sigver.json": _acvp_slh_verify,
    "wycheproof-mldsa65-verify.json": _wycheproof_mldsa(crypto.ED25519),
    "wycheproof-mldsa87-verify.json": _wycheproof_mldsa(crypto.P384),
    "wycheproof-ecdsa-p384-sha384.json": _wycheproof_ecdsa,
    "wycheproof-ed25519.json": _wycheproof_ed25519,
}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for name, run in FILES.items():
        try:
            document = json.loads((Path(sys.argv[1]) / name).read_text("utf-8"))
        except OSError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        results = list(run(document))
        accepted = sum(1 for _, expected, _ in results if expected)
        if not results or not accepted:
            print("error: %s has no usable cases" % name, file=sys.stderr)
            return 2
        for label, expected, got in results:
            if expected != got:
                failed = True
                print("MISMATCH %s %s: expected %s, got %s" % (name, label, expected, got))
        print("%s: %d cases, %d accepting, %d refusing" % (name, len(results), accepted, len(results) - accepted))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
