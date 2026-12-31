#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that what the documentation points to exists.

  link    relative links and images in Markdown, with the heading after `#`
  path    paths of this repository in backticks in Markdown, such as `security/DESIGN.md`, and
          Markdown files named in comments of the code and of the scripts

Links to other sites are not opened. Frozen documents are not checked, because they cannot be
corrected. Usage: python3 scripts/check_links.py [ROOT]      exit 0 all exist, 1 not
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote

REPOSITORY = Path(__file__).resolve().parents[1]
FROZEN = re.compile(
    r"docs/(?:acceptance/(?:records|audits)/|strategy/|adr/000[1-8]-"
    r"|protocols/(?:README|canonical-encoding|error-codes|kw-00[123]-[a-z]+|validation)\.md$)"
    r"|fixtures/|scripts/(?:evidence|ic-r0)/|specs/kw003-transport/")
TOP = "apps|assets|crates|docs|fixtures|scripts|security|specs|tests|tools"
LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)|(?:src|srcset|href)=\"([^\"]+)\"")
PATH = re.compile(rf"`((?:{TOP})/[\w./-]+)`")
NAMED = re.compile(rf"(?<![\w./-])((?:{TOP})/[\w./-]+\.md)\b")
FENCE = re.compile(r"^(```|~~~).*?^\1", re.M | re.S)


def files(root: Path) -> list[str]:
    output = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root, text=True)
    return [name for name in sorted(set(output.split("\0"))) if name and (root / name).is_file()]


def blank(match: re.Match[str]) -> str:
    return "\n" * match[0].count("\n")


def anchors(text: str) -> set[str]:
    """The heading ids that GitHub makes."""
    found: set[str] = set(re.findall(r"<a\s+(?:id|name)=\"([^\"]+)\"", text))
    counts: dict[str, int] = {}
    for title in re.findall(r"^#{1,6}\s+(.+?)\s*#*$", FENCE.sub(blank, text), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        found.add(f"{slug}-{count}" if count else slug)
    return found


def problems(root: Path) -> Iterator[str]:
    for name in files(root):
        if FROZEN.match(name):
            continue
        path = root / name
        if path.suffix == ".md":
            text = path.read_text("utf-8")
            prose = FENCE.sub(blank, text)
            line = lambda match: prose.count("\n", 0, match.start()) + 1
            for match in LINK.finditer(re.sub(r"`[^`\n]*`", lambda m: "`" * len(m[0]), prose)):
                target, _, anchor = unquote(match[1] or match[2]).partition("#")
                if re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.I):
                    continue
                goal = (path.parent / target).resolve() if target else path
                if not goal.is_relative_to(root.resolve()) and target or not goal.exists():
                    yield f"{name}:{line(match)}: link to {target}, which does not exist"
                elif anchor and goal.suffix == ".md" and anchor not in anchors(goal.read_text("utf-8")):
                    yield f"{name}:{line(match)}: {target or name} has no heading #{anchor}"
            for match in PATH.finditer(prose):
                if not (root / match[1]).exists() and not (path.parent / match[1]).exists():
                    yield f"{name}:{line(match)}: `{match[1]}` does not exist"
        elif path.suffix in (".rs", ".py", ".sh", ".toml", ".yml"):
            text = path.read_text("utf-8")
            for match in NAMED.finditer(text):
                if not (root / match[1]).exists() and not (path.parent / match[1]).exists():
                    yield f"{name}:{text.count(chr(10), 0, match.start()) + 1}: {match[1]} does not exist"


def main(arguments: list[str]) -> int:
    root = Path(arguments[0]).resolve() if arguments else REPOSITORY
    found = list(problems(root))
    print("\n".join(found + [f"{len(found)} broken references"]))
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
