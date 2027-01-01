#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Positive controls of check_crypto_inventory.py: every rule must catch a planted violation.

The violations go into a copy of the working tree under target/, the repository is not touched.
The path is fixed so that repeated runs reuse the build of the copy.

Usage: python3 scripts/test_crypto_inventory.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

import check_crypto_inventory as gate

COPY = gate.REPOSITORY / "target" / "crypto-inventory-selftest"


def copy_tree() -> None:
    shutil.rmtree(COPY, ignore_errors=True)
    names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                           cwd=gate.REPOSITORY, check=True, stdout=subprocess.PIPE).stdout.decode().split("\0")
    for name in filter(None, names):
        source, target = gate.REPOSITORY / name, COPY / name
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)


class PlantedViolations(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # The copy shares the built dependencies.
        os.environ.setdefault("CARGO_TARGET_DIR", str(gate.REPOSITORY / "target"))
        copy_tree()

    @contextmanager
    def edited(self, name: str, change: Callable[[str], str]) -> Iterator[None]:
        path = COPY / name
        before = path.read_text("utf-8") if path.exists() else None
        after = change(before or "")
        self.assertNotEqual(before, after, "the edit changed nothing")
        path.write_text(after, "utf-8")
        try:
            yield
        finally:
            path.unlink() if before is None else path.write_text(before, "utf-8")

    @staticmethod
    def problems(rule: str = "") -> list[tuple[str, str]]:
        """Of one rule, or of all that need no cargo."""
        inventory = gate.load(COPY)
        if rule == "format":
            return list(gate.check_format(inventory))
        if rule == "manifest":
            return [*gate.check_manifests(COPY, inventory), *gate.check_paths(COPY)]
        check = {"lock": gate.check_lock, "source": gate.check_source,
                 "policy": gate.check_policy, "location": gate.check_locations}.get(rule, gate.check_files)
        return list(check(COPY, inventory))

    def caught(self, rule: str, text: str, name: str, change: Callable[[str], str]) -> None:
        with self.edited(name, change):
            found = self.problems(rule)
        self.assertTrue(any(r == rule and text in t for r, t in found), f"{rule} `{text}` not in {found}")

    def replaced(self, rule: str, text: str, name: str, old: str, new: str) -> None:
        self.caught(rule, text, name, lambda body: body.replace(old, new, 1))

    def inventory(self, rule: str, text: str, change: Callable[[dict[str, Any]], None]) -> None:
        def apply(body: str) -> str:
            document = json.loads(body)
            change(document)
            return json.dumps(document)
        self.caught(rule, text, gate.INVENTORY, apply)

    @staticmethod
    def component(document: dict[str, Any], ref: str) -> dict[str, Any]:
        return next(c for c in document["components"] if c["bom-ref"] == ref or c["name"] == ref)

    def set_property(self, ref: str, name: str, value: str) -> Callable[[dict[str, Any]], None]:
        def change(document: dict[str, Any]) -> None:
            rows = self.component(document, ref)["properties"]
            next(row for row in rows if row["name"] == gate.PREFIX + name)["value"] = value
        return change

    def test_unchanged_copy_is_clean(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_lock(self) -> None:
        package = '\n[[package]]\nname = "%s"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        self.caught("lock", "ring 1.0.0 is new", "Cargo.lock", lambda body: body + package % "ring")
        self.caught("lock", "harmless 1.0.0 is new", "Cargo.lock", lambda body: body + package % "harmless")
        self.replaced("lock", "slh-dsa 0.2.1 is locked, the inventory has another version", "Cargo.lock",
                      'name = "slh-dsa"\nversion = "0.2.0"', 'name = "slh-dsa"\nversion = "0.2.1"')
        checksum = next(p["checksum"] for p in gate.toml(COPY / "Cargo.lock")["package"] if p["name"] == "argon2")
        self.replaced("lock", "argon2 0.6.0 has another checksum", "Cargo.lock", checksum, "0" * 64)
        self.caught("lock", "hyphaweave-verify 1.0.2 comes from git+https://example.org", "Cargo.lock",
                    lambda body: body.replace("git+https://github.com/haeliotang/hyphaweave", "git+https://example.org/x"))
        self.replaced("lock", "cryptography is 50.0.0", "tools/pyvalidator_v2/requirements.txt",
                      "cryptography==51.0.1", "cryptography==50.0.0")

    def test_inventory_cannot_hide_a_crypto_crate(self) -> None:
        def hide(document: dict[str, Any]) -> None:
            entry = self.component(document, "getrandom")
            document["components"].remove(entry)
            document["metadata"]["properties"].append({"name": gate.PREFIX + "not-crypto", "value": "p384"})
        self.inventory("lock", "p384 cannot be listed", hide)
        self.inventory("lock", "getrandom 0.2.17 is locked, the inventory has another version", hide)

    def test_manifest(self) -> None:
        kernel, table = "crates/kw-kernel/Cargo.toml", "\n[dependencies]\n"
        for line, text in (
            ("getrandom.workspace = true", "kw-kernel: only kw-crypto may depend on getrandom"),
            ('ed25519-dalek = "3.0"', "kw-kernel: only kw-crypto may depend on ed25519-dalek"),
            ('innocent = { package = "p384", version = "=0.14.0" }', "kw-kernel: only kw-crypto may depend on p384"),
            ('md-5 = "0.10"', "kw-kernel: md-5 `0.10` matches nothing"),
            ("sha2.workspace = true", "kw-kernel depends on sha2 0.10.9, not listed"),
            ('serde-extra = "*"', "kw-kernel: serde-extra has no version requirement"),
        ):
            with self.subTest(line):
                self.replaced("manifest", text, kernel, table, f"{table}{line}\n")
        for section in ("build-dependencies", "target.'cfg(unix)'.dependencies"):
            with self.subTest(section):
                self.caught("manifest", "kw-kernel: only kw-crypto may depend on argon2", kernel,
                            lambda body: f'{body}\n[{section}]\nargon2 = "0.6"\n')
        self.replaced("manifest", "Cargo.toml: slh-dsa `=0.3.0` matches nothing", "Cargo.toml", '"=0.2.0"', '"=0.3.0"')
        self.replaced("manifest", "Cargo.toml: ring `0.17` matches nothing", "Cargo.toml",
                      "[workspace.dependencies]", '[workspace.dependencies]\nring = "0.17"')
        # The inventory cannot allow it either.
        with self.edited(kernel, lambda body: body.replace(table, table + "getrandom.workspace = true\n", 1)):
            self.inventory("manifest", "kw-kernel: only kw-crypto may depend on getrandom",
                           self.set_property("pkg:cargo/getrandom@0.4.3", "direct-dependents", "kw-crypto, kw-kernel"))
        self.replaced("manifest", "kw-settlement is listed for sha2 0.10.9 but", "crates/kw-settlement/Cargo.toml",
                      "sha2.workspace = true\n", "")

    def test_source(self) -> None:
        planted = {
            "use md5::Md5;": "forbidden algorithm", "let h = Sha1::new();": "forbidden algorithm",
            "extern crate rsa;": "forbidden algorithm", "let k = RsaPrivateKey::new();": "forbidden algorithm",
            "let k = p384::ecdsa::SigningKey::random();": "a primitive outside kw-crypto",
            "use ed25519_dalek as harmless;": "a primitive outside kw-crypto",
            "use ::ring::digest;": "a primitive outside kw-crypto",
            "let a = '\"'; let k = aws_lc_rs::signature::Ed25519KeyPair::generate();": "a primitive outside kw-crypto",
            "getrandom::fill(&mut key);": "a raw random source", "OsRng.fill_bytes(&mut key);": "a raw random source",
            "let id = Uuid::new_v4();": "a raw random source", "unsafe { libc::arc4random() };": "a raw random source",
            'let f = File::open("/dev/urandom");': "a raw random source",
        }
        for name in ("crates/kw-kernel/src/trust.rs", "apps/kw-cli/tests/planted.rs"):
            for line, text in planted.items():
                with self.subTest(line, name=name):
                    self.caught("source", text, name, lambda body: f"{body}\n{line}\n")
        self.caught("source", "forbidden algorithm", "crates/kw-crypto/src/key.rs", lambda body: body + "\nuse sha1::Sha1;\n")
        self.caught("source", "raw random source", "crates/kw-crypto/src/key.rs",
                    lambda body: body + "\nfn f() { getrandom::fill(&mut [0]); }\n")
        # A dev-dependency covers the tests of its crate, not the sources.
        self.caught("source", "crates/kw-bridge-weave/src/wr.rs", "crates/kw-bridge-weave/src/wr.rs",
                    lambda body: body + "\nuse ed25519_dalek::SigningKey;\n")
        self.caught("source", "scripts/planted.py:1", "scripts/planted.py", lambda _: "hashlib.md5(b'')\n")

    def test_source_ignores_comments_and_text(self) -> None:
        harmless = ('// use md5::Md5;\n/* OsRng /* nested */ rsa::x */\nconst A: &str = "getrandom::fill \\" p384::x";\n'
                    'const B: &str = r#"sha1 "OsRng" "#;\nfn f<\'a>(p384: &\'a str, c: char) -> bool { c == \'"\' }\n')
        with self.edited("crates/kw-kernel/src/trust.rs", lambda body: body + harmless):
            self.assertEqual(self.problems(), [])

    def test_a_crate_name_inside_braces_is_found(self) -> None:
        for line, text in {
            "use {p384 as harmless, std::fs};": "a primitive outside kw-crypto: `use p384`",
            "use ::{std::fs, ring::digest};": "a primitive outside kw-crypto: `use ring::digest`",
            "use hyphaweave_verify::{Report, p384::ecdsa};": "a primitive outside kw-crypto",
            "use {std::{fs, io},\n    r#rsa as harmless};": "a forbidden algorithm: `use rsa`",
            "pub(crate) use {uuid as names};": "a raw random source: `use uuid`",
        }.items():
            with self.subTest(line):
                self.caught("source", text, "crates/kw-kernel/src/trust.rs", lambda body: f"{body}\n{line}\n")

    def test_kw_crypto_uses_only_the_listed_items(self) -> None:
        # AES-GCM, X25519, ML-KEM and P-256 come with AWS-LC and need no new dependency.
        for name, line, item in (
            ("backend", "use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey};", "aws_lc_rs::aead::AES_256_GCM"),
            ("backend", "use aws_lc_rs::agreement::X25519;", "aws_lc_rs::agreement::X25519"),
            ("backend", "fn f() { aws_lc_rs::kem::DecapsulationKey::generate(&ML_KEM_768); }", "aws_lc_rs::kem::"),
            ("backend", "use aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1;", "aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1"),
            ("backend", "use aws_lc_rs as other;", "aws_lc_rs"),
            ("backend", "use {std::fs, aws_lc_rs::signature::*};", "aws_lc_rs::signature::*"),
            ("slh", "use slh_dsa::Shake128f;", "slh_dsa::Shake128f"),
            ("key", "use sha2::Sha224;", "sha2::Sha224"),
            ("policy", "use sha2::Sha256;", "sha2::Sha256"),
        ):
            with self.subTest(line):
                self.caught("source", f"a primitive that is not listed: `{item}", f"crates/kw-crypto/src/{name}.rs",
                            lambda body: f"{body}\n{line}\n")

    def test_code_does_not_come_from_elsewhere(self) -> None:
        kernel = "crates/kw-kernel/src/trust.rs"
        for line, text in {
            '#[path = "../../../planted.rs"]\nmod planted;': "code from ../../../planted.rs",
            '#[cfg_attr(unix, path = "planted.txt")]\nmod planted;': "code from planted.txt",
            'include!("planted.inc");': "code from planted.inc",
            'include!(concat!(env!("OUT_DIR"), "/x.rs"));': "a file whose name is not written out",
            '#[path = "../tests/common/mod.rs"]\nmod planted;': "without #[cfg(test)]",
            '#[path = "../../kw-weave-intake/tests/common/mod.rs"]\nmod planted;': "no .rs file of the crate",
        }.items():
            with self.subTest(line):
                self.caught("source", text, kernel, lambda body: f"{body}\n{line}\n")
        with self.edited(kernel, lambda body: body + '\nconst A: &str = include_str!("model.rs");\n'):
            self.assertEqual(self.problems(), [])

    def test_a_path_leads_to_a_member(self) -> None:
        package = '\n[[package]]\nname = "hidden"\nversion = "1.0.0"\n'
        self.caught("lock", "hidden 1.0.0 has no source and is no member", "Cargo.lock", lambda body: body + package)
        kernel, table = "crates/kw-kernel/Cargo.toml", "\n[dependencies]\n"
        self.replaced("manifest", "kw-kernel: the path of hidden is no member", kernel, table,
                      table + 'hidden = { path = "../../vendor/hidden", version = "1" }\n')
        self.replaced("manifest", "Cargo.toml: the path of hidden is no member", "Cargo.toml",
                      "[workspace.dependencies]", '[workspace.dependencies]\nhidden = { path = "vendor/hidden" }')
        self.caught("manifest", "Cargo.toml: [patch] exchanges", "Cargo.toml",
                    lambda body: body + '\n[patch.crates-io]\nsha2 = { path = "vendor/sha2" }\n')
        self.caught("manifest", "the target ../../hidden.rs is no .rs file", kernel,
                    lambda body: body + '\n[lib]\npath = "../../hidden.rs"\n')

    def test_policy(self) -> None:
        self.caught("policy", "SLH-DSA-SHA2-192s policy:capability-issue: allowed", gate.POLICY, self.loosen)
        self.replaced("policy", "public_key_bytes is 2690", gate.POLICY, "2689", "2690")
        self.replaced("policy", "different suites", gate.POLICY, '"id": "SLH-DSA-SHA2-192s"', '"id": "SLH-DSA-SHA2-128s"')
        self.replaced("policy", "the default is not forbidden", gate.POLICY, '"default": "forbidden"', '"default": "allowed"')
        self.inventory("policy", "id-MLDSA65-Ed25519-SHA512: the best status in security/crypto-policy.json is allowed",
                       self.set_property("id-MLDSA65-Ed25519-SHA512", "policy-status", "preferred"))
        self.inventory("policy", "id-MLDSA65-Ed25519-SHA512 policy:receipt-execute: allowed",
                       self.set_property("id-MLDSA65-Ed25519-SHA512", "policy:receipt-execute", "preferred"))

    @staticmethod
    def loosen(body: str) -> str:
        document = json.loads(body)
        entry = next(e for e in document["entries"] if e["suite"].startswith("SLH") and e["purpose"] == "capability-issue")
        entry["status"] = "allowed"
        return json.dumps(document, indent=2) + "\n"

    def test_policy_compiled_in_rust(self) -> None:
        self.assertEqual(list(gate.check_rust_policy(COPY)), [])
        with self.edited(gate.POLICY, self.loosen):
            self.assertEqual([rule for rule, _ in gate.check_rust_policy(COPY)], ["policy"])
        with self.edited("crates/kw-crypto/tests/public_api.rs", lambda body: body.replace(
                "fn committed_policy_file_is_current", "fn renamed", 1)):
            self.assertEqual([rule for rule, _ in gate.check_rust_policy(COPY)], ["policy"])

    def test_usage(self) -> None:
        usage = gate.cargo_usage(COPY)
        self.assertEqual(list(gate.check_usage(gate.load(COPY), usage)), [])
        document = json.loads((COPY / gate.INVENTORY).read_text("utf-8"))
        self.set_property("fips205", "usage", "production")(document)
        found = list(gate.check_usage(gate.Inventory(document), usage))
        self.assertEqual([text for _, text in found], ["fips205 0.5.0 is dev-only, the inventory says production"])

    def test_location(self) -> None:
        def move(key: str, value: str) -> Callable[[dict[str, Any]], None]:
            return lambda document: self.component(document, "alg/sha-256")["evidence"]["occurrences"][0].update({key: value})
        self.inventory("location", "gone.rs does not exist", move("location", "crates/gone.rs"))
        self.inventory("location", "does not exist", move("location", "../outside"))
        self.inventory("location", "no `NoSuchName`", move("symbol", "NoSuchName"))

    def test_format(self) -> None:
        self.inventory("format", "not a CycloneDX", lambda d: d.update(specVersion="1.4"))
        self.inventory("format", "used twice", lambda d: d["components"].append(d["components"][0]))
        self.inventory("format", "which is no component", lambda d: d["dependencies"][0]["provides"].append("alg/none"))
        self.inventory("format", "alg/sha-256: unknown quantum-status", self.set_property("alg/sha-256", "quantum-status", "fine"))
        self.inventory("format", "alg/ecdsa-p384 is resistant, this script says vulnerable",
                       self.set_property("alg/ecdsa-p384", "quantum-status", "resistant"))
        self.inventory("format", "alg/new is resistant, this script says nothing",
                       lambda d: self.component(d, "alg/sha-256").update({"bom-ref": "alg/new"}))
        self.inventory("format", "alg/sha-256 is missing",
                       lambda d: self.component(d, "alg/sha-256").update({"bom-ref": "alg/new"}))
        self.inventory("format", "boundary/weave-record must refer to exactly", lambda d: self.component(
            d, "boundary/weave-record")["cryptoProperties"]["protocolProperties"]["cryptoRefArray"].remove("alg/sha-384"))
        self.inventory("format", "alg/sha-256 has no migration", self.set_property("alg/sha-256", "migration", ""))


if __name__ == "__main__":
    unittest.main()
