#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that frozen files are byte for byte what they were.

  security/frozen-corpora.sha256    the 0.1 contract corpus and the weave-record samples j1, j2, keys
  security/frozen-documents.sha256  the 0.2 corpus, acceptance records, strategy, ADR 0001-0008, the
                                    0.1 protocol texts and schemas, scripts/evidence

A changed or missing file fails. So does an additional one, except below OPEN, where new records
come beside the old ones and are not checked until they are listed. The format is that of
`shasum -a 256 -c`.

The digests of both manifests are pinned below and in .github/workflows/ci.yml, so a file and its
manifest cannot be changed together unnoticed. Who changes the pins too can still do it: that is for
the review to see. The 0.2 corpus changes only after a ruling of the maintainer; then its lines and
the pins change in the same commit.

Usage: python3 scripts/check_frozen_corpora.py          exit 0 unchanged, 1 changed, 2 no usable manifest
Controls: scripts/test_gates.py.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
CORPORA = "security/frozen-corpora.sha256"
DOCUMENTS = "security/frozen-documents.sha256"
PINS = {
    CORPORA: "ad33f53008c6e1bcc49760062e8d6c4c704b694e8030a35e31cf036f1453a8f0",
    DOCUMENTS: "d44665c01e27d5d293dbf2ea04b7e28084dda4a659effd595433686c5629e394",
}
ROOTS = {
    CORPORA: (
        "fixtures/contract",
        "fixtures/weave-record/j1",
        "fixtures/weave-record/j2",
        "fixtures/weave-record/keys",
    ),
    DOCUMENTS: (
        "docs/acceptance/records",
        "docs/adr/000[1-8]-*.md",
        "docs/protocols/README.md",
        "docs/protocols/canonical-encoding.md",
        "docs/protocols/error-codes.md",
        "docs/protocols/kw-001-capability.md",
        "docs/protocols/kw-002-receipt.md",
        "docs/protocols/kw-003-transport.md",
        "docs/protocols/validation.md",
        "docs/strategy",
        "fixtures/contract-0.2",
        "scripts/evidence",
        "specs/kw001-capability/schema.json",
        "specs/kw002-receipt/schema.json",
        "specs/kw003-transport",
    ),
}
OPEN = ("docs/acceptance/records/", "docs/strategy/")
LINE = re.compile(r"([0-9a-f]{64})  (\S.*)")


def current(manifest: str) -> dict[str, str]:
    found = {}
    for root in ROOTS[manifest]:
        places = sorted(REPOSITORY.glob(root))
        if not places:
            raise ValueError("nothing at %s" % root)
        for place in places:
            for path in sorted(place.rglob("*")) if place.is_dir() else [place]:
                if path.name in (".DS_Store", "__pycache__") or "__pycache__" in path.parts:
                    continue
                if path.is_dir() and not path.is_symlink():
                    continue
                name = path.relative_to(REPOSITORY).as_posix()
                # A link is no frozen content, whatever it points to.
                found[name] = "symlink" if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def recorded(manifest: str) -> dict[str, str]:
    content = (REPOSITORY / manifest).read_bytes()
    if hashlib.sha256(content).hexdigest() != PINS[manifest]:
        raise ValueError("the manifest is not the pinned one")
    result: dict[str, str] = {}
    for number, line in enumerate(content.decode("utf-8").splitlines(), 1):
        if line.startswith("#") or not line:
            continue
        match = LINE.fullmatch(line)
        if match is None or match.group(2) in result:
            raise ValueError("line %d is malformed or repeated" % number)
        result[match.group(2)] = match.group(1)
    return result


def check(manifest: str) -> tuple[int, list[str]]:
    expected, found = recorded(manifest), current(manifest)
    problems = ["missing     " + name for name in sorted(expected.keys() - found.keys())]
    problems += [
        "additional  " + name for name in sorted(found.keys() - expected.keys()) if not name.startswith(OPEN)]
    problems += [
        "changed     " + name for name in sorted(expected.keys() & found.keys()) if expected[name] != found[name]]
    return len(expected), problems


def main(argv: list[str]) -> int:
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for manifest in PINS:
        try:
            count, problems = check(manifest)
        except (OSError, ValueError) as exc:
            print("error: %s: %s" % (manifest, exc), file=sys.stderr)
            return 2
        print("\n".join(problems + ["%s: %d frozen files, %d problems" % (manifest, count, len(problems))]))
        failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
