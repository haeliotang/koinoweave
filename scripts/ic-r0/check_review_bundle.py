#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify the deterministic review bundle against the manifest and source bytes."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs/research/ic-r0/evidence/review-manifest.json"
BUILD = ROOT / "scripts/ic-r0/build_review_bundle.py"
META = ROOT / "docs/research/ic-r0/evidence/review-bundle.json"
OUT = ROOT / "docs/research/ic-r0/evidence/review-bundle-check.json"


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    expected = {item["path"] for item in manifest["artifacts"]}
    expected.update(
        {
            "docs/research/ic-r0/review-package.md",
            "docs/research/ic-r0/evidence/review-manifest.json",
        }
    )
    errors: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        bundle_path = Path(directory) / "review.tar.gz"
        second_path = Path(directory) / "review-2.tar.gz"
        process = subprocess.run(
            [sys.executable, str(BUILD), "--output", str(bundle_path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if process.returncode != 0:
            print(process.stderr, file=sys.stderr)
            return 1
        metadata = json.loads(META.read_text())
        data = bundle_path.read_bytes()
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        if digest != metadata["sha256"]:
            errors.append("bundle digest does not match metadata")
        if metadata.get("bundle") and Path(metadata["bundle"]).name != metadata["bundle"]:
            errors.append("bundle metadata stores a path, not a stable name")
        second = subprocess.run(
            [sys.executable, str(BUILD), "--output", str(second_path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if second.returncode != 0:
            errors.append("second bundle build failed")
        elif second_path.read_bytes() != data:
            errors.append("bundle build is not deterministic")
        with tarfile.open(bundle_path, mode="r:gz") as archive:
            names = set()
            for member in archive.getmembers():
                names.add(member.name)
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    errors.append(f"unsafe bundle path: {member.name}")
                    continue
                extracted = archive.extractfile(member)
                if extracted is None:
                    errors.append(f"cannot read bundle entry: {member.name}")
                    continue
                if extracted.read() != (ROOT / member.name).read_bytes():
                    errors.append(f"bundle bytes differ: {member.name}")
    if names != expected:
        errors.append(f"bundle entries differ: extra={sorted(names - expected)} missing={sorted(expected - names)}")
    docs_to_check = [
        ROOT / "docs/research/ic-r0/review-bundle-check.md",
        ROOT / "docs/research/ic-r0/review-package.md",
    ]
    for doc in docs_to_check:
        if f"{len(names)} entries" not in doc.read_text():
            errors.append(f"{doc.name}: entry count is stale")
    runbook = (ROOT / "docs/research/ic-r0/review-runbook.md").read_text()
    if f"{len(manifest['artifacts'])} artifacts" not in runbook:
        errors.append("review-runbook.md: manifest artifact count is stale")
    document = {
        "format": "ic-r0-review-bundle-check/0",
        "status": "OK" if not errors else "FAILED",
        "entries": len(names) if 'names' in locals() else 0,
        "sha256": digest if 'digest' in locals() else None,
        "errors": errors,
        "not_external_validation": True,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 review bundle check OK: {len(names)} entries, bytes match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
