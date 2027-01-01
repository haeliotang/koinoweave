#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the code base against security/CRYPTO-INVENTORY.json (CycloneDX 1.6).

  lock      every package of Cargo.lock is a member of the workspace, an inventoried crypto
            package (same version, source and checksum) or listed as reviewed and not cryptographic
  manifest  only the listed workspace crates depend directly on a crypto package; the libraries
            in ONLY_KW_CRYPTO belong to kw-crypto alone, elsewhere they are dev-dependencies;
            a path leads to a member, and a crate is built from its own .rs files
  usage     production, build, dev-only and not-built are what `cargo tree` says
  source    forbidden algorithms and raw random sources in the code; kw-crypto takes only the
            items in PRIMITIVE_ITEMS from the libraries; no code from outside the crate or from
            files with another name than *.rs
  policy    security/crypto-policy.json, the inventory and the policy compiled in Rust agree
  location  every listed code location exists and contains its symbol
  format    the inventory is complete, its references resolve, and quantum status and required
            references are those pinned here

People alone review the descriptions, standards and migration notes in the inventory, and whether
a package is rightly called not cryptographic. This script does not judge them.

Usage: python3 scripts/check_crypto_inventory.py [--root DIR]      exit 0 agree, 1 disagree, 2 error
Needs Python 3.11 and cargo. Positive controls: scripts/test_crypto_inventory.py.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator

REPOSITORY = Path(__file__).resolve().parents[1]
INVENTORY = "security/CRYPTO-INVENTORY.json"
POLICY = "security/crypto-policy.json"
PREFIX = "koinoweave:"
PRIMITIVES = "kw-crypto"

# security/DESIGN.md, section 2. The inventory cannot grant another crate a normal dependency on these.
ONLY_KW_CRYPTO = {
    "aws-lc-rs", "aws-lc-sys", "slh-dsa", "ml-dsa", "fips205", "p256", "p384", "ecdsa", "rsa", "ed25519",
    "ed25519-dalek", "curve25519-dalek", "chacha20", "chacha20poly1305", "argon2", "blake2", "hmac",
    "getrandom", "rand", "rand_core", "fastrand", "sha3", "shake", "keccak",
}
# A package with such a name cannot be declared "not cryptographic".
SUSPICIOUS = re.compile(
    r"crypt|cipher|sign|digest|\bmd-?\d|sha-?\d|shake|keccak|blake|hmac|hkdf|pbkdf|argon|aes|gcm|chacha|poly1305"
    r"|rsa|dsa|ecd|25519|448|\b[pk]\d{3}\b|curve|kem|kyber|dilithium|falcon|sphincs|fips|random|rand|entropy"
    r"|tls|ssl|ring$|sodium|aws-lc|zeroize|subtle|x509|pkcs|ssh|jwt|jose|noise")

# A mistake here is a wrong claim, so a change of the inventory alone does not pass.
QUANTUM_STATUS = {
    "suite/mldsa87-p384": "hybrid", "suite/mldsa65-ed25519": "hybrid", "suite/slh-dsa-sha2-192s": "resistant",
    "alg/ml-dsa-87": "resistant", "alg/ml-dsa-65": "resistant", "alg/ecdsa-p384": "vulnerable",
    "alg/ed25519": "vulnerable", "alg/ed25519-weave": "vulnerable", "alg/rfc3161-rsa": "vulnerable",
    "alg/rfc3161-ecdsa": "vulnerable", "alg/sha-256": "resistant", "alg/sha-512": "resistant",
    "alg/sha-384": "resistant", "alg/shake": "resistant", "alg/hmac-sha2": "resistant", "alg/blake2b": "resistant",
    "alg/xchacha20-poly1305": "resistant", "alg/argon2id": "resistant", "alg/os-random": "resistant",
    "alg/aws-lc-random": "resistant", "alg/fastrand": "not-applicable", "alg/crc-32": "not-applicable",
}
_SUITES = {"suite/mldsa87-p384", "suite/mldsa65-ed25519"}
REQUIRED_REFS = {
    "artifact/kw-001": _SUITES | {"alg/sha-256"}, "artifact/kw-002": _SUITES | {"alg/sha-256"},
    "artifact/kw-004": _SUITES | {"suite/slh-dsa-sha2-192s", "alg/sha-256"},
    "artifact/kw-005": _SUITES | {"alg/sha-256"},
    "artifact/interop-binding": _SUITES | {"alg/ed25519-weave", "alg/sha-256"},
    "artifact/recovery-file": {"alg/argon2id", "alg/xchacha20-poly1305"},
    "artifact/event-chain": {"alg/sha-256"}, "artifact/bundle": {"alg/sha-256", "alg/crc-32"},
    "artifact/policy": _SUITES | {"suite/slh-dsa-sha2-192s"},
    "boundary/weave-record": {"alg/ed25519-weave", "alg/rfc3161-rsa", "alg/rfc3161-ecdsa", "alg/sha-256",
                              "alg/sha-384", "alg/sha-512"},
    "boundary/weave-record-2": _SUITES - {"suite/mldsa87-p384"} | {
        "suite/slh-dsa-sha2-192s", "alg/rfc3161-rsa", "alg/rfc3161-ecdsa", "alg/sha-256", "alg/sha-384", "alg/sha-512"},
    "boundary/sqlite": {"alg/xchacha20-poly1305"},
}
# From the best to the worst, as in the policy file.
STATUS_ORDER = ("preferred", "allowed", "history-only", "forbidden")

USAGES = {"production", "build", "dev-only", "not-built"}
QUANTUM = {"resistant", "vulnerable", "hybrid", "not-applicable"}
ASSET_PROPERTIES = ("standard", "quantum-status", "policy-status", "migration")

Problems = Iterator[tuple[str, str]]


class Inventory:
    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.components = document["components"]
        self.not_crypto = {
            row["value"] for row in document["metadata"]["properties"] if row["name"] == PREFIX + "not-crypto"}
        self.cargo = {
            (c["name"], c["version"]): c for c in self.components if c.get("purl", "").startswith("pkg:cargo/")}
        self.pypi = {c["name"]: c for c in self.components if c.get("purl", "").startswith("pkg:pypi/")}


def prop(component: dict[str, Any], name: str) -> str | None:
    return next((p["value"] for p in component.get("properties", []) if p["name"] == PREFIX + name), None)


def dependents(component: dict[str, Any]) -> set[str]:
    """`{"kw-crypto", "kw-ledger", "kw-weave-intake (dev)"}`"""
    return {item.strip() for item in (prop(component, "direct-dependents") or "").split(",") if item.strip()}


def toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text("utf-8"))


# --- lock ---------------------------------------------------------------------------------------


def check_lock(root: Path, inventory: Inventory) -> Problems:
    locked = toml(root / "Cargo.lock")["package"]
    packages = {(p["name"], p["version"]): p for p in locked if "source" in p}
    members = manifests(root)
    # A package without a source is code from a path. It is reviewed here only as a member.
    for package in locked:
        if "source" not in package and package["name"] not in members:
            yield "lock", f"{package['name']} {package['version']} has no source and is no member of the workspace"
    names = {name for name, _ in packages}
    for (name, version), package in sorted(packages.items()):
        entry = inventory.cargo.get((name, version))
        if entry is None:
            if any(name == known for known, _ in inventory.cargo):
                yield "lock", f"{name} {version} is locked, the inventory has another version"
            elif name not in inventory.not_crypto:
                yield "lock", f"{name} {version} is new: add it as a crypto package or as {PREFIX}not-crypto"
            continue
        checksum = next((h["content"] for h in entry.get("hashes", []) if h["alg"] == "SHA-256"), None)
        if checksum != package.get("checksum"):
            yield "lock", f"{name} {version} has another checksum than the inventory"
        if not package["source"].startswith("registry+https://github.com/rust-lang/crates.io-index") \
                and prop(entry, "source") != package["source"]:
            yield "lock", f"{name} {version} comes from {package['source']}, not listed in the inventory"
    for name, version in sorted(inventory.cargo.keys() - packages.keys()):
        yield "lock", f"{name} {version} is in the inventory but not in Cargo.lock"
    for name in sorted(inventory.not_crypto):
        if name not in names:
            yield "lock", f"{name} is listed as not cryptographic but not in Cargo.lock"
        if SUSPICIOUS.search(name) or name in ONLY_KW_CRYPTO:
            yield "lock", f"{name} cannot be listed as not cryptographic"
    pinned = dict(re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)",
                             (root / "tools/pyvalidator_v2/requirements.txt").read_text("utf-8"), re.M))
    for name, entry in inventory.pypi.items():
        if pinned.get(name) != entry["version"]:
            yield "lock", f"{name} is {pinned.get(name)} in requirements.txt, {entry['version']} in the inventory"


# --- manifest -----------------------------------------------------------------------------------


def manifests(root: Path) -> dict[str, tuple[Path, dict[str, Any]]]:
    found = {}
    for member in toml(root / "Cargo.toml")["workspace"]["members"]:
        for path in sorted(root.glob(member + "/Cargo.toml")):
            manifest = toml(path)
            found[manifest["package"]["name"]] = (path.parent, manifest)
    return found


def direct(manifest: dict[str, Any], shared: dict[str, Any]) -> Iterator[tuple[str, str, bool]]:
    """(package, version requirement, only a dev-dependency) for every table, targets included."""
    for table in (manifest, *manifest.get("target", {}).values()):
        for section, dev in (("dependencies", False), ("build-dependencies", False), ("dev-dependencies", True)):
            for key, value in table.get(section, {}).items():
                if isinstance(value, dict) and value.get("workspace"):
                    value = shared.get(key, {})
                value = {"version": value} if isinstance(value, str) else value
                yield value.get("package", key), value.get("version", ""), dev


def check_paths(root: Path) -> Problems:
    """Code that comes into the build by a path instead of a name in Cargo.lock."""
    workspace = toml(root / "Cargo.toml")
    members = manifests(root)
    folders = {folder.resolve() for folder, _ in members.values()}
    for table in ("patch", "replace"):
        if workspace.get(table):
            yield "manifest", f"Cargo.toml: [{table}] exchanges reviewed packages"
    sources = [("Cargo.toml", root, {"dependencies": workspace["workspace"].get("dependencies", {})})]
    sources += [(name, folder, manifest) for name, (folder, manifest) in members.items()]
    for owner, folder, manifest in sources:
        for table in (manifest, *manifest.get("target", {}).values()):
            for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                for name, value in table.get(section, {}).items():
                    if isinstance(value, dict) and "path" in value and (folder / value["path"]).resolve() not in folders:
                        yield "manifest", f"{owner}: the path of {name} is no member of the workspace"
        package = manifest.get("package", {})
        targets = [manifest.get("lib", {}), {"path": package.get("build")}]
        targets += [t for kind in ("bin", "example", "test", "bench") for t in manifest.get(kind, [])]
        for target in targets:
            path = target.get("path")
            if isinstance(path, str) and not (path.endswith(".rs") and inside(folder, folder / path)):
                yield "manifest", f"{owner}: the target {path} is no .rs file of the crate"


def inside(folder: Path, path: Path) -> bool:
    return path.resolve().is_relative_to(folder.resolve())


def satisfies(version: str, requirement: str) -> bool:
    """Cargo's `=x.y.z` and caret requirements, the only forms used here. Others are refused."""
    match = re.fullmatch(r"([=^]?)\s*(\d+(?:\.\d+){0,2})", requirement)
    if match is None:
        return False
    want = [int(part) for part in match[2].split(".")]
    have = [int(part) for part in re.match(r"\d+\.\d+\.\d+", version)[0].split(".")]
    if match[1] == "=":
        return have[:len(want)] == want
    fixed = next((i + 1 for i, part in enumerate(want) if part), len(want))
    return have[:fixed] == want[:fixed] and have >= want


def check_manifests(root: Path, inventory: Inventory) -> Problems:
    shared = toml(root / "Cargo.toml")["workspace"].get("dependencies", {})
    names = {name for name, _ in inventory.cargo}
    is_crypto = lambda name: name in names or name in ONLY_KW_CRYPTO or SUSPICIOUS.search(name)
    seen: dict[tuple[str, str], set[str]] = {key: set() for key in inventory.cargo}

    def entries(name: str, requirement: str) -> list[tuple[str, str]]:
        return [key for key in inventory.cargo if key[0] == name and satisfies(key[1], requirement)]

    members = manifests(root)
    for name, requirement, _ in direct({"dependencies": shared}, {}):
        if name not in members and is_crypto(name) and not entries(name, requirement):
            yield "manifest", f"Cargo.toml: {name} `{requirement}` matches nothing in the inventory"
    for crate, (_, manifest) in members.items():
        for name, requirement, dev in direct(manifest, shared):
            if name in members:
                continue
            if requirement in ("", "*"):
                yield "manifest", f"{crate}: {name} has no version requirement"
                continue
            if not is_crypto(name):
                continue
            if name in ONLY_KW_CRYPTO and crate != PRIMITIVES and not dev:
                yield "manifest", f"{crate}: only {PRIMITIVES} may depend on {name}"
            found = entries(name, requirement)
            if not found:
                yield "manifest", f"{crate}: {name} `{requirement}` matches nothing in the inventory"
            for key in found:
                seen[key].add(crate + (" (dev)" if dev else ""))
    for key, entry in inventory.cargo.items():
        for crate in sorted(seen[key] - dependents(entry)):
            yield "manifest", f"{crate} depends on {key[0]} {key[1]}, not listed in the inventory"
        for crate in sorted(dependents(entry) - seen[key]):
            yield "manifest", f"{crate} is listed for {key[0]} {key[1]} but does not depend on it"


# --- usage --------------------------------------------------------------------------------------


def cargo_usage(root: Path) -> Callable[[str, str], str]:
    def tree(edges: str) -> set[tuple[str, str]]:
        output = subprocess.run(
            ["cargo", "tree", "--locked", "--workspace", "--target", "all", "--prefix", "none", "-e", edges],
            cwd=root, check=True, text=True, stdout=subprocess.PIPE).stdout
        return set(re.findall(r"^(\S+) v(\S+)", output, re.M))

    trees = [("production", tree("normal,no-proc-macro")), ("build", tree("normal,build")),
             ("dev-only", tree("normal,build,dev"))]
    return lambda name, version: next((label for label, found in trees if (name, version) in found), "not-built")


def check_usage(inventory: Inventory, usage: Callable[[str, str], str]) -> Problems:
    for (name, version), entry in inventory.cargo.items():
        if (actual := usage(name, version)) != prop(entry, "usage"):
            yield "usage", f"{name} {version} is {actual}, the inventory says {prop(entry, 'usage')}"


# --- source -------------------------------------------------------------------------------------

TOKENS = re.compile(
    r"""//[^\n]*|/\*|(?P<raw>\b(?:b|c)?r(?P<hash>\#*)")|(?P<text>\b[bc]?"|")"""
    r"""|b?'(?:\\(?:u\{[^}]*\}|x..|.)|[^\\'\n])'""", re.S)


def split_rust(source: str) -> tuple[str, str]:
    """The code without comments and literals, and the string literals; both keep the line numbers."""
    code, text, at = [], [], 0
    blank = lambda part: "".join("\n" if c == "\n" else " " for c in part)
    while match := TOKENS.search(source, at):
        start, end = match.span()
        code.append(source[at:start])
        text.append(blank(source[at:start]))
        literal = False
        if match[0] == "/*":
            depth = 1
            while depth and (step := re.compile(r"/\*|\*/").search(source, end)):
                depth, end = depth + (1 if step[0] == "/*" else -1), step.end()
            end = len(source) if depth else end
        elif match["raw"]:
            close = source.find('"' + match["hash"], end)
            end, literal = len(source) if close < 0 else close + 1 + len(match["hash"]), True
        elif match["text"]:
            close = re.compile(r'(?:[^"\\]|\\.)*"', re.S).match(source, end)
            end, literal = close.end() if close else len(source), True
        part = source[start:end]
        code.append('""' + blank(part)[2:] if literal else blank(part))
        text.append(part if literal else blank(part))
        at = end
    return "".join(code) + source[at:], "".join(text) + blank(source[at:])


def path_of(*crates: str) -> str:
    """A crate used in a path, imported or renamed. For names inside braces see `imports`."""
    names = "|".join(crates)
    return rf"\b(?:{names})\s*::|\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:{names})\b"


def expand(tree: str) -> Iterator[str]:
    """The paths of a `use` tree: `a::{b as x, c::*}` gives `a::b` and `a::c::*`."""
    tree = tree.strip()
    opening = tree.find("{")
    if opening < 0:
        path = re.sub(r"\s+", "", re.sub(r"\s+as\s+\w+\s*$", "", tree)).removeprefix("::").replace("r#", "")
        if path:
            yield path.removesuffix("::self")
        return
    depth, body = 0, tree[opening + 1:tree.rfind("}")]
    prefix = tree[:opening]
    parts, begin = [], 0
    for at, char in enumerate(body):
        depth += (char == "{") - (char == "}")
        if char == "," and depth == 0:
            parts.append(body[begin:at])
            begin = at + 1
    for part in (*parts, body[begin:]):
        if part.strip():
            yield from expand(prefix + part.strip().removeprefix("::"))


def imports(code: str) -> Iterator[tuple[int, str]]:
    """(offset, path) of everything that `use` and `extern crate` name."""
    for match in re.finditer(r"\buse\s+([\w\s:{}*,#]+);|\bextern\s+crate\s+((?:r#)?\w+)", code):
        for path in expand(match[1] or match[2]):
            yield match.start(), path


NEVER_CRATES = ("md_5", "md5", "sha1", "rsa", "des", "rc4")
PRIMITIVE_CRATES = (
    "aws_lc_rs", "aws_lc_sys", "ring", "openssl", "boring", "sodiumoxide", "slh_dsa", "ml_dsa", "fips204", "fips205",
    "argon2", "chacha20", "chacha20poly1305", "aes", "aes_gcm", "hmac", "hkdf", "blake2", "blake3", "sha3", "p256",
    "p384", "p521", "k256", "ecdsa", "ed25519", "ed25519_dalek", "curve25519_dalek", "x25519_dalek")
RANDOM_CRATES = ("getrandom", "rand", "rand_core", "fastrand", "oorandom", "uuid")
NEVER = re.compile(
    r"\b(?:md_?[245]|Md[245]|MD[245]|sha_?1|Sha1|SHA_?1|CC_MD5|CC_SHA1|SHA1_FOR_LEGACY_USE_ONLY)\b"
    r"|\b(?:CC_)?(?:MD5|SHA1)_\w+|\b(?:Rsa|RSA)\w*|\b(?:rc4|Rc4|TripleDes|TdesEde\w*)\b|" + path_of("md_5", "rsa", "des"))
PRIMITIVE = re.compile(
    path_of(*PRIMITIVE_CRATES)
    + r"|\b(?:Ed25519|Ecdsa|ECDSA)(?:KeyPair|SigningKey|VerifyingKey|_\w+)\b")
RANDOM = re.compile(
    path_of(*RANDOM_CRATES)
    + r"|\b(?:OsRng|SysRng|ThreadRng|SmallRng|StdRng|thread_rng|SystemRandom|RandomState|new_v[47])\b"
    r"|\b(?:arc4random\w*|getentropy|SecRandomCopyBytes|RAND_bytes|srand|drand48)\b|\blibc\s*::\s*(?:getrandom|rand)\b")
RANDOM_FILE = re.compile(r"/dev/u?random")
# The places in kw-crypto where a random source is named: aws_lc_rs::rand::SystemRandom is a parameter of signing.
RANDOM_PLACES = {"src/rng.rs": {"getrandom"}, "src/backend.rs": {"SystemRandom", "rand"}}

# What the production code of kw-crypto takes from the libraries. An item that is not here, for example
# AES-GCM, a key exchange or another curve, is a new primitive and needs a decision, not only an import.
LIBRARIES = re.compile(r"\b(?:aws_lc_rs|aws_lc_sys|slh_dsa|argon2|chacha20poly1305|sha2)(?:\s*::\s*\w+)+")
PRIMITIVE_ITEMS = {
    "src/aead.rs": {"chacha20poly1305::" + item for item in (
        "XChaCha20Poly1305", "XNonce", "aead::Aead", "aead::Payload", "KeyInit")},
    "src/backend.rs": {"aws_lc_rs::rand::SystemRandom"} | {"aws_lc_rs::signature::" + item for item in (
        "ECDSA_P384_SHA384_ASN1", "ECDSA_P384_SHA384_ASN1_SIGNING", "ED25519",
        "EcdsaKeyPair", "Ed25519KeyPair", "KeyPair", "ML_DSA_65", "ML_DSA_65_SIGNING", "ML_DSA_87", "ML_DSA_87_SIGNING",
        "ParsedPublicKey", "PqdsaKeyPair", "PqdsaSigningAlgorithm", "PqdsaVerificationAlgorithm", "PqdsaVerifier")},
    "src/composite.rs": {"sha2::Digest", "sha2::Sha512"},
    "src/kdf.rs": {"argon2::" + item for item in ("Algorithm", "Argon2", "Block", "Version", "Params")},
    "src/key.rs": {"sha2::Digest", "sha2::Sha256"},
    "src/slh.rs": {"slh_dsa::" + item for item in ("Sha2_192s", "Signature", "SigningKey", "VerifyingKey")},
    "src/weave.rs": {"sha2::Digest", "sha2::Sha256"},
    "src/weave2.rs": {"sha2::Digest", "sha2::Sha384"},
}
# Test support that several crates compile with `#[path]`.
SHARED_TEST_SUPPORT = {"crates/kw-contract/tests/hostile/mutate.rs", "crates/kw-weave-intake/tests/common/mod.rs"}


def library_items(code: str) -> Iterator[tuple[int, str]]:
    """(offset, path) of everything named from a library that has primitives."""
    crates = {"aws_lc_rs", "aws_lc_sys", "slh_dsa", "argon2", "chacha20poly1305", "sha2"}
    for at, path in imports(code):
        if path.split("::")[0] in crates:
            yield at, path
    # Paths outside `use`. An offset inside a `use` item was handled above.
    items = [match.span() for match in re.finditer(r"\buse\s+[^;]*;", code)]
    for match in LIBRARIES.finditer(code):
        if not any(start <= match.start() < end for start, end in items):
            yield match.start(), re.sub(r"\s+", "", match[0])


def foreign_code(root: Path, folder: Path, path: Path, code: str, text: str, test: bool) -> Iterator[tuple[int, str]]:
    """`#[path]` and `include!` that lead out of the crate or to a file that no rule reads."""
    found = [(m.start(), m.end()) for m in re.finditer(r"#!?\s*\[[^\]]*?\bpath\s*=\s*", code)]
    found += [(m.start(), m.end()) for m in re.finditer(r"\binclude\s*!\s*[(\[{]\s*", code)]
    for start, end in found:
        literal = re.match(r'"([^"\\]*)"', text[end:])
        if literal is None:
            yield start, "a file whose name is not written out"
            continue
        target = path.parent / literal[1]
        name = target.resolve().relative_to(root.resolve()).as_posix() if inside(root, target) else literal[1]
        if test and name in SHARED_TEST_SUPPORT:
            continue
        if target.suffix != ".rs" or not inside(folder, target):
            yield start, f"code from {literal[1]}, no .rs file of the crate"
        elif not test and target.resolve().relative_to(folder.resolve()).parts[0] != "src" \
                and not code[:start].rstrip().endswith("#[cfg(test)]"):
            yield start, f"test code from {literal[1]} without #[cfg(test)]"


def check_source(root: Path, inventory: Inventory) -> Problems:
    dev = {}
    for (name, _), entry in inventory.cargo.items():
        for crate in dependents(entry):
            if crate.endswith(" (dev)"):
                dev.setdefault(crate[:-6], set()).add(name.replace("-", "_"))
    for crate, (folder, _) in manifests(root).items():
        for path in sorted(folder.rglob("*.rs")):
            inside_crate, name = path.relative_to(folder), path.relative_to(root).as_posix()
            code, text = split_rust(path.read_text("utf-8"))
            test = inside_crate.parts[0] in ("tests", "examples", "benches")
            allowed = dev.get(crate, set()) if test else set()
            rules = [(NEVER, code, "a forbidden algorithm"), (RANDOM_FILE, text, "a raw random source")]
            if crate != PRIMITIVES:
                rules.append((PRIMITIVE, code, f"a primitive outside {PRIMITIVES}"))
            rules.append((RANDOM, code, "a raw random source"))
            line_of = lambda offset: code.count("\n", 0, offset) + 1
            production = crate == PRIMITIVES and not test and inside_crate.parts[:2] != ("src", "tests")
            for at, used in imports(code):
                words = set(used.split("::"))
                for crates, what in ((NEVER_CRATES, "a forbidden algorithm"),
                                     (() if crate == PRIMITIVES else PRIMITIVE_CRATES, f"a primitive outside {PRIMITIVES}"),
                                     (RANDOM_CRATES, "a raw random source")):
                    if not words & set(crates) or words & allowed or (crate == PRIMITIVES and crates is RANDOM_CRATES and (
                            not production or words & RANDOM_PLACES.get(inside_crate.as_posix(), set()))):
                        continue
                    yield "source", f"{name}:{line_of(at)}: {what}: `use {used}`"
            if production:
                items = PRIMITIVE_ITEMS.get(inside_crate.as_posix(), set())
                for at, used in library_items(code):
                    if not any(used == item or used.startswith(item + "::") for item in items):
                        yield "source", f"{name}:{line_of(at)}: a primitive that is not listed: `{used}`"
            for at, what in foreign_code(root, folder, path, code, text, test):
                yield "source", f"{name}:{line_of(at)}: {what}"
            for pattern, where, what in rules:
                for match in pattern.finditer(where):
                    words = set(re.findall(r"\w+", match[0]))
                    if words & allowed:
                        continue
                    if crate == PRIMITIVES and what == "a raw random source" and (
                            test or inside_crate.parts[:2] == ("src", "tests")
                            or words & RANDOM_PLACES.get(inside_crate.as_posix(), set())):
                        continue
                    line = where.count("\n", 0, match.start()) + 1
                    yield "source", f"{name}:{line}: {what}: `{' '.join(match[0].split())}`"
    script = re.compile(r"\bmd5\b|\bsha1(?:sum)?\b|\bshasum\s+(?!-a\s*(?:256|384|512))|\bRSA\b", re.I)
    names = Path(__file__).name, "test_crypto_inventory.py"
    for folder in ("scripts", "tools/pyvalidator_v2"):
        for path in sorted((root / folder).glob("*")):
            if path.suffix in (".py", ".sh") and path.name not in names:
                for number, line in enumerate(path.read_text("utf-8").splitlines(), 1):
                    if not line.lstrip().startswith("#") and (match := script.search(line)):
                        yield "source", f"{path.relative_to(root)}:{number}: a forbidden algorithm: `{match[0]}`"


# --- policy -------------------------------------------------------------------------------------


def check_policy(root: Path, inventory: Inventory) -> Problems:
    policy = json.loads((root / POLICY).read_text("utf-8"))
    suites = {c["name"]: c for c in inventory.components if prop(c, "suite") == "true"}
    if policy.get("default") != "forbidden":
        yield "policy", f"{POLICY}: the default is not forbidden"
    if set(suites) != {suite["id"] for suite in policy["suites"]}:
        yield "policy", f"{POLICY} and the inventory have different suites"
    for suite in policy["suites"]:
        for name, value in suite.items():
            if name != "id" and prop(suites.get(suite["id"], {}), name.replace("_", "-")) != str(value):
                yield "policy", f"{suite['id']}: {name} is {value} in {POLICY}, not in the inventory"
        ranks = [STATUS_ORDER.index(e["status"]) for e in policy["entries"] if e["suite"] == suite["id"]]
        best = STATUS_ORDER[min(ranks, default=len(STATUS_ORDER) - 1)]
        if (listed := prop(suites.get(suite["id"], {}), "policy-status")) != best:
            yield "policy", f"{suite['id']}: the best status in {POLICY} is {best}, the inventory says {listed}"
    want = {(e["suite"], "policy:" + e["purpose"]): e["status"] for e in policy["entries"]}
    if len(want) != len(policy["suites"]) * len(policy["purposes"]):
        yield "policy", f"{POLICY}: not one entry for every suite and purpose"
    have = {(suite, p["name"][len(PREFIX):]): p["value"] for suite, c in suites.items()
            for p in c["properties"] if p["name"].startswith(PREFIX + "policy:")}
    for key in sorted(want.keys() | have.keys()):
        if want.get(key) != have.get(key):
            yield "policy", f"{key[0]} {key[1]}: {want.get(key)} in {POLICY}, {have.get(key)} in the inventory"


def check_rust_policy(root: Path) -> Problems:
    """kw-crypto's own test compares the file byte for byte with the compiled policy. It must run and pass."""
    run = subprocess.run(
        ["cargo", "test", "--locked", "-p", PRIMITIVES, "--test", "public_api", "--",
         "--exact", "committed_policy_file_is_current"],
        cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if run.returncode or "test result: ok. 1 passed" not in run.stdout:
        print(run.stdout[-2000:], file=sys.stderr)
        yield "policy", f"{POLICY} is not confirmed as the policy compiled in {PRIMITIVES}"


# --- location and format ------------------------------------------------------------------------


def check_locations(root: Path, inventory: Inventory) -> Problems:
    for component in inventory.components:
        for place in component.get("evidence", {}).get("occurrences", []):
            path = root / place["location"]
            if not path.resolve().is_relative_to(root.resolve()) or not path.exists():
                yield "location", f"{component['bom-ref']}: {place['location']} does not exist"
            elif "symbol" in place and (not path.is_file() or place["symbol"] not in path.read_text("utf-8")):
                yield "location", f"{component['bom-ref']}: no `{place['symbol']}` in {place['location']}"


def check_format(inventory: Inventory) -> Problems:
    document = inventory.document
    if (document.get("bomFormat"), document.get("specVersion")) != ("CycloneDX", "1.6"):
        yield "format", "not a CycloneDX 1.6 document"
    counts = Counter(c["bom-ref"] for c in inventory.components)
    refs = set(counts) | {document["metadata"]["component"]["bom-ref"]}
    for ref in sorted(ref for ref, count in counts.items() if count > 1):
        yield "format", f"{ref} is used twice"
    provided = set()
    for row in document["dependencies"]:
        provided |= set(row.get("provides", []))
        for ref in [row["ref"], *row.get("dependsOn", []), *row.get("provides", [])]:
            if ref not in refs:
                yield "format", f"dependency on {ref}, which is no component"
    for ref in sorted((QUANTUM_STATUS.keys() | REQUIRED_REFS.keys()) - refs):
        yield "format", f"{ref} is missing"
    for c in inventory.components:
        ref = c["bom-ref"]
        if not c.get("description"):
            yield "format", f"{ref} has no description"
        if c["type"] == "library":
            if ref != c["purl"] or f"@{c['version']}" not in c["purl"]:
                yield "format", f"{ref}: purl, version and bom-ref differ"
            if prop(c, "usage") not in USAGES:
                yield "format", f"{ref} has no usage"
            continue
        crypto = c.get("cryptoProperties", {})
        for name in ASSET_PROPERTIES:
            if not prop(c, name):
                yield "format", f"{ref} has no {name}"
        if prop(c, "quantum-status") not in QUANTUM:
            yield "format", f"{ref}: unknown quantum-status"
        elif crypto.get("assetType") == "algorithm" and prop(c, "quantum-status") != QUANTUM_STATUS.get(ref):
            yield "format", f"{ref} is {prop(c, 'quantum-status')}, this script says {QUANTUM_STATUS.get(ref, 'nothing')}"
        if ref in REQUIRED_REFS:
            listed = set(crypto.get("protocolProperties", {}).get("cryptoRefArray", []))
            if listed != REQUIRED_REFS[ref]:
                yield "format", f"{ref} must refer to exactly {', '.join(sorted(REQUIRED_REFS[ref]))}"
        if not c.get("evidence", {}).get("occurrences"):
            yield "format", f"{ref} has no code location"
        if crypto.get("assetType") == "algorithm" and ref not in provided:
            yield "format", f"no library provides {ref}"
        material = crypto.get("relatedCryptoMaterialProperties", {})
        used = [material.get("algorithmRef"), material.get("securedBy", {}).get("algorithmRef"),
                *crypto.get("protocolProperties", {}).get("cryptoRefArray", [])]
        for other in used:
            if other is not None and other not in refs:
                yield "format", f"{ref} refers to {other}, which is no component"


# ------------------------------------------------------------------------------------------------


def load(root: Path) -> Inventory:
    return Inventory(json.loads((root / INVENTORY).read_text("utf-8")))


def check_files(root: Path, inventory: Inventory) -> Problems:
    """Everything that needs no cargo."""
    yield from check_format(inventory)
    yield from check_lock(root, inventory)
    yield from check_manifests(root, inventory)
    yield from check_paths(root)
    yield from check_source(root, inventory)
    yield from check_policy(root, inventory)
    yield from check_locations(root, inventory)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=REPOSITORY)
    root = parser.parse_args().root.resolve()
    try:
        inventory = load(root)
        problems = [*check_files(root, inventory), *check_usage(inventory, cargo_usage(root)), *check_rust_policy(root)]
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    for rule, text in problems:
        print(f"{rule:9} {text}")
    assets = sum(c["type"] == "cryptographic-asset" for c in inventory.components)
    print(f"{assets} cryptographic assets, {len(inventory.cargo)} crypto crates, "
          f"{len(inventory.not_crypto)} other crates, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
