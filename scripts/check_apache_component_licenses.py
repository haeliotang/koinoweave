#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the dependency closure of Apache-2.0 contract components, and the licence of each layer.

The main `deny.toml` allowlist covers the AGPL application as a whole. Apache
contract crates have a stricter requirement: a closed-source product must be
able to implement the contract, so their normal/build dependency closure may
only use permissive licences. This script separately checks `kw-contract` and
`kw-crypto` with its own allowlist. It is deliberately not part of `cargo deny check licenses`.

It also checks that every Rust source and manifest carries the licence of its layer in
LICENSING.md: a file that was copied from the AGPL kernel into an Apache crate, or the other way
round, has the wrong header.

Usage: python3 scripts/check_apache_component_licenses.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOTS = ("kw-contract", "kw-crypto")
ALLOWED = {
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "CC0-1.0",
}


def metadata() -> dict:
    return json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            text=True,
        )
    )


def split_top(expr: str, operator: str) -> list[str]:
    """Split on a top-level SPDX operator, preserving parenthesised groups."""
    parts: list[str] = []
    depth = 0
    start = 0
    token = f" {operator} "
    i = 0
    while i < len(expr):
        char = expr[i]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(token, i):
            parts.append(expr[start:i].strip())
            i += len(token)
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def enclosed(expr: str) -> bool:
    """True if the first parenthesis is closed by the last character."""
    if not expr.startswith("("):
        return False
    depth = 0
    for index, char in enumerate(expr):
        depth += (char == "(") - (char == ")")
        if depth == 0:
            return index == len(expr) - 1
    return False


def accepted(expr: str) -> bool:
    expr = expr.strip()
    # Only a pair that encloses the whole expression may go: `(A) AND (B)` also starts and
    # ends with a parenthesis (audit finding SC-06).
    while enclosed(expr):
        expr = expr[1:-1].strip()
    # OR: any acceptable branch is enough.
    or_parts = split_top(expr, "OR")
    if len(or_parts) > 1:
        return any(accepted(part) for part in or_parts)
    # AND: every branch must be acceptable.
    and_parts = split_top(expr, "AND")
    if len(and_parts) > 1:
        return all(accepted(part) for part in and_parts)
    # Cargo packages sometimes still use the legacy slash form (`MIT/Apache-2.0`).
    if "/" in expr and "(" not in expr:
        return any(accepted(part) for part in expr.split("/"))
    return expr in ALLOWED


SELF_TEST = {
    "MIT": True,
    "GPL-3.0-only": False,
    "": False,
    "MIT/Apache-2.0": True,
    "MIT OR GPL-3.0-only": True,
    "MIT AND GPL-3.0-only": False,
    "Apache-2.0 WITH LLVM-exception": True,
    "((MIT OR Apache-2.0))": True,
    "(MIT OR Apache-2.0) AND (GPL-3.0-only)": False,
    "(GPL-3.0-only) AND (MIT OR Apache-2.0)": False,
    "(MIT OR GPL-3.0-only) AND (GPL-3.0-only OR ISC)": True,
    "(MIT) OR (GPL-3.0-only)": True,
    "GPL-3.0-only AND MIT/Apache-2.0": False,
    "(GPL-3.0-only AND ISC)/MIT": False,
    "(MIT": False,
    "MIT)": False,
    ")MIT(": False,
}


def self_test() -> None:
    """The evaluator is a gate, so it proves itself on every run."""
    for expr, expected in SELF_TEST.items():
        if accepted(expr) is not expected:
            raise SystemExit(f"self-test failed: `{expr}` should be {expected}")


REPOSITORY = Path(__file__).resolve().parents[1]
# LICENSING.md. The first prefix that fits decides. REUSE.toml alone speaks for frozen files.
FROZEN = ("scripts/evidence/", "scripts/ic-r0/")
LAYERS = (
    ("crates/kw-contract/", "Apache-2.0"),
    ("crates/kw-crypto/", "Apache-2.0"),
    ("tools/pyvalidator", "Apache-2.0"),
    ("crates/", "AGPL-3.0-or-later"),
    ("apps/", "AGPL-3.0-or-later"),
    ("tests/", "AGPL-3.0-or-later"),
    ("scripts/", "AGPL-3.0-or-later"),
)
IDENTIFIER = "SPDX-License-" + "Identifier: "


def layer_failures(root: Path) -> tuple[int, list[str]]:
    """How many files were looked at, and which have not the header of their layer."""
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root, text=True
    ).split("\0")
    count, failures = 0, []
    for name in sorted(set(filter(None, names))):
        licence = next((licence for prefix, licence in LAYERS if name.startswith(prefix)), None)
        path = root / name
        if licence is None or name.startswith(FROZEN) or path.suffix not in (".rs", ".py", ".sh", ".toml") or not path.is_file():
            continue
        count += 1
        head = path.read_text("utf-8").splitlines()[:5]
        found = [line.split(IDENTIFIER, 1)[1].strip() for line in head if IDENTIFIER in line]
        if found != [licence]:
            failures.append(f"{name}: the header says {found or 'nothing'}, the layer is {licence}")
    return count, failures


def main() -> int:
    self_test()
    count, wrong = layer_failures(REPOSITORY)
    data = metadata()
    packages = {package["id"]: package for package in data["packages"]}
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    by_name = {package["name"]: package for package in data["packages"]}
    failures: list[str] = list(wrong)
    if not count:
        failures.append("no source file was found")
    for package in data["packages"]:
        if package["source"] is None:
            path = Path(package["manifest_path"]).resolve().relative_to(REPOSITORY).as_posix()
            licence = next((licence for prefix, licence in LAYERS if path.startswith(prefix)), None)
            if package["license"] != licence:
                failures.append(f"{path}: license `{package['license']}`, the layer is {licence}")
    checked: set[str] = set()

    for root_name in ROOTS:
        root = by_name.get(root_name)
        if root is None:
            failures.append(f"{root_name}: package not found")
            continue
        stack = [root["id"]]
        closure: set[str] = set()
        while stack:
            package_id = stack.pop()
            if package_id in closure:
                continue
            closure.add(package_id)
            node = nodes.get(package_id)
            if node is None:
                continue
            for dep in node["deps"]:
                kinds = {entry.get("kind") or "normal" for entry in dep.get("dep_kinds", [])}
                if kinds & {"normal", "build"}:
                    stack.append(dep["pkg"])
        checked |= closure
        for package_id in sorted(closure):
            package = packages[package_id]
            expression = package.get("license")
            if not expression:
                failures.append(
                    f"{root_name}: {package['name']} has no SPDX license expression"
                )
                continue
            if not accepted(expression):
                failures.append(
                    f"{root_name}: {package['name']} license `{expression}` is not permissive-only"
                )

    print(f"Apache component roots: {', '.join(ROOTS)}")
    print(f"Checked dependency packages: {len(checked)}")
    print(f"Checked licence headers: {count}")
    if failures:
        print("FAILED")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("PASS: Apache component dependency closure is permissive-only")
    print("Allowed:", ", ".join(sorted(ALLOWED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
