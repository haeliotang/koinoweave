#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a deterministic review bundle from the review manifest."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs/research/ic-r0/evidence/review-manifest.json"
OUT = ROOT / "docs/research/ic-r0/evidence/review-bundle.json"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    paths = sorted({item["path"] for item in manifest["artifacts"]})
    paths.extend(["docs/research/ic-r0/review-package.md", "docs/research/ic-r0/evidence/review-manifest.json"])
    paths = sorted(set(paths))
    payload = io.BytesIO()
    with gzip.GzipFile(fileobj=payload, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            for relative in paths:
                path = (ROOT / relative).resolve()
                if not path.is_file() or ROOT not in path.parents:
                    print(f"invalid bundle path: {relative}", file=sys.stderr)
                    return 1
                data = path.read_bytes()
                info = tarfile.TarInfo(relative)
                info.size = len(data)
                info.mtime = 0
                info.mode = 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))
    data = payload.getvalue()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    output_path = args.output
    if output_path is not None:
        output_path.write_bytes(data)
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-review-bundle/0",
                "status": "OK",
                "bundle": output_path.name if output_path else None,
                "bytes": len(data),
                "sha256": digest,
                "entries": paths,
                "entry_count": len(paths),
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"IC-R0 review bundle OK: {len(paths)} entries, sha256={digest[:20]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
