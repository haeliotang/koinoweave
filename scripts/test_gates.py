#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Positive controls of the checks in run_checks.sh: each must catch a planted violation.

The violations go into a copy of the working tree under target/, the repository is not touched.
The controls of check_crypto_inventory.py are in test_crypto_inventory.py. Those of
check_secrets.sh are in that script and run each time; here is only what needs no gitleaks.

Usage: python3 scripts/test_gates.py
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

import check_frozen_corpora
import check_test_run

REPOSITORY = Path(__file__).resolve().parents[1]
COPY = REPOSITORY / "target" / "gates-selftest"
FROZEN_FILE = "fixtures/contract/README.md"
RECORDS = "docs/acceptance/records"
GIT = ("git", "-c", "user.name=control", "-c", "user.email=control@example.org", "-c", "commit.gpgsign=false", "-C")


def copy_tree() -> None:
    shutil.rmtree(COPY, ignore_errors=True)
    names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                           cwd=REPOSITORY, check=True, stdout=subprocess.PIPE).stdout.decode().split("\0")
    for name in filter(None, names):
        source, target = REPOSITORY / name, COPY / name
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, target)
    # Some checks ask git for the names of the files or for the commit.
    subprocess.run([*GIT, str(COPY), "init", "-q"], check=True)
    subprocess.run([*GIT, str(COPY), "commit", "-q", "--allow-empty", "-m", "start"], check=True)


class Planted(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not COPY.exists() or not getattr(Planted, "copied", False):
            copy_tree()
            Planted.copied = True

    @contextmanager
    def edited(self, name: str, change: Callable[[str], str]) -> Iterator[None]:
        path = COPY / name
        before = path.read_bytes() if path.exists() else None
        after = change((before or b"").decode()).encode()
        self.assertNotEqual(before, after, "the edit changed nothing")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(after)
        try:
            yield
        finally:
            path.unlink() if before is None else path.write_bytes(before)

    def replaced(self, name: str, old: str, new: str):
        def change(text: str) -> str:
            self.assertIn(old, text)
            return text.replace(old, new, 1)
        return self.edited(name, change)

    def appended(self, name: str, text: str):
        return self.edited(name, lambda before: before + text)

    def call(self, *command: str, **environment: str) -> tuple[int, str]:
        done = subprocess.run(command, cwd=COPY, env={**os.environ, **environment}, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return done.returncode, done.stdout

    def refuses(self, command: tuple[str, ...], message: str, code: int = 1, **environment: str) -> None:
        got, output = self.call(*command, **environment)
        self.assertEqual(got, code, output)
        self.assertIn(message, output)

    def passes(self, command: tuple[str, ...], **environment: str) -> str:
        code, output = self.call(*command, **environment)
        self.assertEqual(code, 0, output)
        return output


class TestRun(unittest.TestCase):
    """check_test_run.py: a green end of cargo is not enough."""

    def log(self, run: str, tests: int) -> str:
        names = "".join(f"test some::{name} ... ok\n" for name in check_test_run.REQUIRED[run])
        return names + f"test result: ok. {tests} passed; 0 failed; 0 ignored; 0 measured\n"

    def test_complete_run(self) -> None:
        listed = "".join(f"{name}: test\n" for name in check_test_run.IGNORED_TESTS)
        for run, minimum in check_test_run.MINIMUM.items():
            self.assertGreater(minimum, 0, run)
            self.assertTrue(check_test_run.REQUIRED[run], run)
            self.assertEqual(check_test_run.problems(run, self.log(run, minimum), listed), [])

    def test_too_few_tests(self) -> None:
        for run, minimum in check_test_run.MINIMUM.items():
            found = check_test_run.problems(run, self.log(run, minimum - 1), None)
            self.assertEqual(len(found), 1, found)
            self.assertIn("tests passed, at least", found[0])

    def test_required_test_is_gone_or_ignored(self) -> None:
        for run, names in check_test_run.REQUIRED.items():
            for name in names:
                for line in ("", f"test some::{name} ... ignored\n"):
                    log = self.log(run, 9999).replace(f"test some::{name} ... ok\n", line)
                    self.assertEqual(check_test_run.problems(run, log, None), [f"{name} did not run and pass"])

    def test_ignored_tests(self) -> None:
        known = "".join(f"{name}: test\n" for name in check_test_run.IGNORED_TESTS)
        log = self.log("workspace", 9999)
        self.assertEqual(check_test_run.problems("workspace", log, known + "a::other: test\n"),
                         ["other is ignored"])
        self.assertEqual(len(check_test_run.problems("workspace", log, "0 tests, 0 benchmarks\n")),
                         len(check_test_run.IGNORED_TESTS))


class Shell(unittest.TestCase):
    def test_no_early_exit_after_a_pipe(self) -> None:
        """With pipefail, `x | grep -q` fails at random: grep stops reading and x gets SIGPIPE."""
        for script in sorted((REPOSITORY / "scripts").glob("*.sh")):
            text = script.read_text()
            if re.search(r"^set -\w*o pipefail", text, re.M):
                self.assertEqual(re.findall(r"^.*\|\s*(?:grep\s+-\w*q|head\b).*$", text, re.M), [], script.name)


class RunChecks(Planted):
    SCRIPT = "scripts/run_checks.sh"

    def test_arguments(self) -> None:
        for arguments in ([""], ["no-such-gate"], ["links", ""], ["--allow-not-run", "", "links"],
                          ["--allow-not-run", "no-such-gate", "links"], ["fmt clippy"]):
            code, output = self.call("bash", self.SCRIPT, *arguments)
            self.assertEqual(code, 2, output)
            self.assertNotIn("== ", output)

    def test_a_gate_that_was_not_run_is_not_green(self) -> None:
        # `false` has no Python packages.
        gate = ("bash", self.SCRIPT, "validator-0.1")
        self.refuses(gate, "a gate was not run", 3, KW_PYTHON="false")
        self.refuses((*gate, "--allow-not-run", "validator-0.1"), "no gate was run", 3, KW_PYTHON="false")
        self.passes((*gate, "links", "--allow-not-run", "validator-0.1"), KW_PYTHON="false")

    @contextmanager
    def stub(self) -> Iterator[tuple[Path, dict[str, str]]]:
        """A cargo that builds nothing and whose tests are green without running any."""
        cargo, rustc = shutil.which("cargo"), shutil.which("rustc")
        with tempfile.TemporaryDirectory(dir=REPOSITORY / "target") as name:
            place = Path(name)
            for tool, text in {
                "rustc": f"if [ \"$1\" = --version ]; then echo 'rustc 1.94.0 (stub)'; else exec '{rustc}' \"$@\"; fi",
                "cargo": "case \"$1\" in build) ;;\n"
                         "test) printf 'running 0 tests\\n\\ntest result: ok. 0 passed; 0 failed; 0 ignored\\n' ;;\n"
                         f"*) exec '{cargo}' \"$@\" ;; esac",
            }.items():
                (place / tool).write_text(f"#!/bin/sh\n{text}\n")
                (place / tool).chmod(0o755)
            yield place, {"PATH": f"{place}:{os.environ['PATH']}", "CARGO_TARGET_DIR": str(place / "out")}

    def test_gates_count_their_tests(self) -> None:
        with self.stub() as (place, environment):
            for gate in ("test", "test-hooks", "weave-vectors"):
                self.refuses(("bash", self.SCRIPT, gate), "FAIL", KW_WEAVE_VECTORS=str(place),
                             KW_WEAVE_2_VECTORS=str(place), **environment)

    def test_results_come_from_the_target_directory_in_use(self) -> None:
        library = "libkw_ffi.dylib" if sys.platform == "darwin" else "libkw_ffi.so"
        with self.stub() as (place, environment):
            for directory, content in ((COPY / "target/release", "stale"), (place / "out/release", "new")):
                directory.mkdir(parents=True, exist_ok=True)
                for name in ("kw", "koinod", library):
                    (directory / name).write_text(content)
            self.passes(("bash", self.SCRIPT, "sbom"), **environment)
            sums = (COPY / "target/dist/SHA256SUMS").read_text()
            self.assertEqual(sums.count(hashlib.sha256(b"new").hexdigest()), 3, sums)
            self.assertNotIn(hashlib.sha256(b"stale").hexdigest(), sums)


class NoTestHooks(Planted):
    CHECK = ("sh", "scripts/check_no_test_hooks.sh")

    def test_unchanged_tree(self) -> None:
        self.passes(self.CHECK)

    def test_unknown_hook_features(self) -> None:
        for name in ("test_hooks", "fault_injection", "TestHook2", "hooks"):
            with self.appended("crates/kw-transport/Cargo.toml", f"\n[features]\n{name} = []\n"):
                self.refuses(self.CHECK, f"the feature {name} is not known here")
        with self.appended("crates/kw-transport/Cargo.toml", '\n[features]\n"fault.x" = []\n'):
            code, _ = self.call(*self.CHECK)
            self.assertNotEqual(code, 0)

    def test_ordinary_feature_switches_a_hook_on(self) -> None:
        with self.replaced("apps/kw-cli/Cargo.toml", "[features]\n", '[features]\nfast = ["test-hooks"]\n'):
            self.refuses(self.CHECK, "the feature fast enables")

    def test_hook_for_one_target_only(self) -> None:
        for target in ('cfg(target_os = "android")', 'cfg(windows)'):
            text = (f"\n[target.'{target}'.dependencies]\n"
                    'kw-weave-intake = { path = "../../crates/kw-weave-intake", features = ["test-hooks"] }\n')
            with self.appended("apps/kw-cli/Cargo.toml", text):
                self.refuses(self.CHECK, "production dependency tree enables kw-weave-intake/test-hooks")

    def test_writer_of_the_retired_version(self) -> None:
        text = ("\n[target.'cfg(windows)'.dependencies]\n"
                'kw-bridge-weave = { path = "../../crates/kw-bridge-weave", features = ["retired-weave-1-writer"] }\n')
        with self.appended("apps/kw-cli/Cargo.toml", text):
            self.refuses(self.CHECK, "enables kw-bridge-weave/retired-weave-1-writer")

    def test_writer_of_the_retired_version_by_another_name(self) -> None:
        enables = '[features]\nold-export = ["kw-bridge-weave/retired-weave-1-writer"]\n'
        with self.replaced("apps/kw-cli/Cargo.toml", "[features]\n", enables):
            self.refuses(self.CHECK, "the feature old-export enables the writer of weave-record/1")

    def test_error_of_cargo_is_no_success(self) -> None:
        with self.appended("crates/kw-ledger/Cargo.toml", "\nnot toml\n"):
            self.refuses(self.CHECK, "FAIL: cargo tree", 2)


class Frozen(Planted):
    CHECK = ("python3", "scripts/check_frozen_corpora.py")

    def test_unchanged_tree(self) -> None:
        self.passes(self.CHECK)

    def test_a_changed_file_in_every_part(self) -> None:
        roots = [root for roots in check_frozen_corpora.ROOTS.values() for root in roots]
        for root in roots:
            place = sorted(COPY.glob(root))[0]
            path = place if place.is_file() else min(p for p in place.rglob("*") if p.is_file())
            name = path.relative_to(COPY).as_posix()
            before = path.read_bytes()
            path.write_bytes(before + b"\n")
            try:
                self.refuses(self.CHECK, "changed     " + name)
            finally:
                path.write_bytes(before)

    def test_a_missing_and_an_additional_file(self) -> None:
        path = COPY / FROZEN_FILE
        before = path.read_bytes()
        path.unlink()
        try:
            self.refuses(self.CHECK, "missing     " + FROZEN_FILE)
        finally:
            path.write_bytes(before)
        with self.edited("fixtures/contract-0.2/new.json", lambda _: "{}"):
            self.refuses(self.CHECK, "additional  fixtures/contract-0.2/new.json")
        with self.edited(RECORDS + "/new/record.md", lambda _: "a new record\n"):
            self.passes(self.CHECK)

    def test_a_file_together_with_its_manifest(self) -> None:
        old = hashlib.sha256((COPY / FROZEN_FILE).read_bytes()).hexdigest()
        with self.appended(FROZEN_FILE, "\nchanged\n"):
            new = hashlib.sha256((COPY / FROZEN_FILE).read_bytes()).hexdigest()
            with self.replaced(check_frozen_corpora.CORPORA, old, new):
                self.refuses(self.CHECK, "the manifest is not the pinned one", 2)

    def test_the_workflow_pins_the_same_manifests(self) -> None:
        workflow = (REPOSITORY / ".github/workflows/ci.yml").read_text()
        for name, digest in check_frozen_corpora.PINS.items():
            self.assertRegex(workflow, re.escape(f"{digest}  {name}"))


class Licences(Planted):
    CHECK = ("python3", "scripts/check_apache_component_licenses.py")
    APACHE = "SPDX-License-Identifier: " + "Apache-2.0"
    AGPL = "SPDX-License-Identifier: " + "AGPL-3.0-or-later"

    def test_unchanged_tree(self) -> None:
        self.passes(self.CHECK)

    def test_header_of_another_layer(self) -> None:
        for name, old, new in (("crates/kw-contract/src/canonical.rs", self.APACHE, self.AGPL),
                               ("crates/kw-crypto/src/suite.rs", self.APACHE, self.AGPL),
                               ("crates/kw-kernel/src/replay.rs", self.AGPL, self.APACHE)):
            with self.replaced(name, old, new):
                self.refuses(self.CHECK, f"{name}: the header says")

    def test_new_file_without_header(self) -> None:
        with self.edited("crates/kw-crypto/src/new.rs", lambda _: "//! No header.\n"):
            self.refuses(self.CHECK, "crates/kw-crypto/src/new.rs: the header says nothing")

    def test_manifest_licence(self) -> None:
        line = next(line for line in (COPY / "crates/kw-contract/Cargo.toml").read_text().splitlines()
                    if line.startswith("license"))
        with self.replaced("crates/kw-contract/Cargo.toml", line, 'license = "AGPL-3.0-or-later"'):
            self.refuses(self.CHECK, "crates/kw-contract/Cargo.toml: license")


class Links(Planted):
    CHECK = ("python3", "scripts/check_links.py")

    def test_unchanged_tree(self) -> None:
        self.passes(self.CHECK)

    def test_broken_references(self) -> None:
        missing = "security/" + "NOT-THERE.md"
        for name, text, message in (
                ("README.md", f"\n[a]({missing})\n", f"link to {missing}"),
                ("README.md", "\n[a](LICENSING.md#no-such-heading)\n", "has no heading #no-such-heading"),
                ("README.md", f"\nSee `{missing}`.\n", f"`{missing}` does not exist"),
                ("crates/kw-crypto/src/lib.rs", f"\n// See {missing}.\n", f"{missing} does not exist")):
            with self.appended(name, text):
                self.refuses(self.CHECK, message)


class Secrets(Planted):
    def test_an_ignore_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(dir=REPOSITORY / "target") as name:
            git = (*GIT, name)
            self.passes((*git, "init", "-q"))
            self.passes((*git, "commit", "-q", "--allow-empty", "-m", "start"))
            path = Path(name, ".gitleaksignore")
            path.write_text("x\n")
            self.refuses(("bash", "scripts/check_secrets.sh", name), "hides findings")
            # Also if it was committed once and is gone now.
            self.passes((*git, "add", "-A"))
            self.passes((*git, "commit", "-q", "-m", "ignore"))
            path.unlink()
            self.refuses(("bash", "scripts/check_secrets.sh", name), "hides findings")


if __name__ == "__main__":
    unittest.main()
