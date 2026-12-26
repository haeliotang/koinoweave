#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that the historical fixture corpora are byte for byte what they were.

`security/frozen-corpora.sha256` lists every file of the 0.1 contract corpus and of the
weave-record samples j1, j2 and keys. A changed, missing or additional file fails. The format
is that of `shasum -a 256 -c`, which can be used instead but does not notice additional files.

Usage: python3 scripts/check_frozen_corpora.py          exit 0 unchanged, 1 changed, 2 no usable manifest
       python3 scripts/check_frozen_corpora.py --write  only if the manifest does not exist yet
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
MANIFEST = REPOSITORY / "security" / "frozen-corpora.sha256"
ROOTS = (
    "fixtures/contract",
    "fixtures/weave-record/j1",
    "fixtures/weave-record/j2",
    "fixtures/weave-record/keys",
)
HEADER = """\
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
#
# Frozen corpora, checked by scripts/check_frozen_corpora.py. Never regenerate this file.
"""
LINE = re.compile(r"([0-9a-f]{64})  (\S.*)")


def current() -> dict[str, str]:
    found = {}
    for root in ROOTS:
        for path in sorted((REPOSITORY / root).rglob("*")):
            if path.name == ".DS_Store" or (path.is_dir() and not path.is_symlink()):
                continue
            name = path.relative_to(REPOSITORY).as_posix()
            # A link is no frozen content, whatever it points to.
            found[name] = "symlink" if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def recorded() -> dict[str, str]:
    result: dict[str, str] = {}
    for number, line in enumerate(MANIFEST.read_text("utf-8").splitlines(), 1):
        if line.startswith("#") or not line:
            continue
        match = LINE.fullmatch(line)
        if match is None or match.group(2) in result:
            raise ValueError("line %d is malformed or repeated" % number)
        result[match.group(2)] = match.group(1)
    for root in ROOTS:
        if not any(name.startswith(root + "/") for name in result):
            raise ValueError("no entry for %s" % root)
    return result


def main(argv: list[str]) -> int:
    if argv == ["--write"]:
        lines = "".join("%s  %s\n" % (digest, name) for name, digest in sorted(current().items()))
        try:
            with MANIFEST.open("x", encoding="utf-8") as output:
                output.write(HEADER + lines)
        except FileExistsError:
            print("error: %s exists and is never rewritten" % MANIFEST, file=sys.stderr)
            return 2
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        expected = recorded()
    except (OSError, ValueError) as exc:
        print("error: %s: %s" % (MANIFEST, exc), file=sys.stderr)
        return 2
    found = current()
    problems = ["missing     " + name for name in sorted(expected.keys() - found.keys())]
    problems += ["additional  " + name for name in sorted(found.keys() - expected.keys())]
    problems += ["changed     " + name for name in sorted(expected.keys() & found.keys()) if expected[name] != found[name]]
    print("\n".join(problems + ["%d frozen files, %d problems" % (len(expected), len(problems))]))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
