#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that local Markdown links under docs/research/ic-r0 resolve."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/research/ic-r0"
OUT = ROOT / "docs/research/ic-r0/evidence/docs-links.json"
DOC = ROOT / "docs/research/ic-r0/docs-links.md"
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HEADING = re.compile(r"^(#+)\s+(.+)$", re.MULTILINE)


def slug(text: str) -> str:
    text = text.strip().lower()
    text = re.sub(r"[`*_\[\]():]", "", text)
    text = re.sub(r"[^a-z0-9\s-]", "", text)
    return re.sub(r"\s+", "-", text).strip("-")


def main() -> int:
    checked = 0
    anchors_checked = 0
    missing = []
    anchor_cache: dict[Path, set[str]] = {}

    def anchors(path: Path) -> set[str]:
        if path not in anchor_cache:
            anchor_cache[path] = {
                slug(match.group(2)) for match in HEADING.finditer(path.read_text())
            }
        return anchor_cache[path]

    for path in sorted(DOCS.rglob("*.md")):
        for target in LINK.findall(path.read_text()):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            checked += 1
            file_part, _, anchor = target.partition("#")
            resolved = (path.parent / file_part).resolve() if file_part else path.resolve()
            if not resolved.exists():
                missing.append({"source": str(path.relative_to(ROOT)), "target": target})
                continue
            if anchor and resolved.suffix == ".md":
                anchors_checked += 1
                if anchor not in anchors(resolved):
                    missing.append({"source": str(path.relative_to(ROOT)), "target": target})
    document = {
        "format": "ic-r0-docs-links/0",
        "status": "OK" if not missing else "FAILED",
        "links_checked": checked,
        "anchors_checked": anchors_checked,
        "missing": missing,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if f"{checked} local links resolve" not in DOC.read_text():
        missing.append({"source": "docs-links.md", "target": f"stale count (expected {checked})"})
    if missing:
        for item in missing:
            print(f"{item['source']}: {item['target']}", file=sys.stderr)
        return 1
    print(f"IC-R0 docs links OK: {checked} local links resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
