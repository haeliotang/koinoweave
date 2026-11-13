#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independently verify the deterministic review manifest."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs/research/ic-r0/evidence/review-manifest.json"
OUT = ROOT / "docs/research/ic-r0/evidence/review-manifest-check.json"
REQUIRED = {
    "docs/research/ic-r0/README.md",
    "docs/research/ic-r0/institution-ir-1-draft.schema.json",
    "docs/research/ic-r0/acceptance-report.md",
    "docs/research/ic-r0/evidence/ic-r0-evidence.json",
    "docs/research/ic-r0/evidence/acceptance.json",
    "docs/research/ic-r0/evidence/ir-semantics.json",
    "docs/research/ic-r0/evidence/exported-workshop.ir.json",
    "docs/research/ic-r0/evidence/domain-pack-conformance.json",
    ".github/workflows/research-ic-r0.yml",
}


def digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    document = json.loads(MANIFEST.read_text())
    artifacts = document.get("artifacts", [])
    errors = []
    questions = document.get("review_questions", [])
    if len(questions) != 6:
        errors.append("review_questions must contain six entries")
    if not any("founder-exit" in question for question in questions):
        errors.append("review_questions must include founder-exit recovery")
    paths = [item.get("path") for item in artifacts]
    if len(paths) != len(set(paths)):
        errors.append("duplicate artifact paths")
    for item in artifacts:
        raw = item["path"]
        if Path(raw).is_absolute() or ".." in Path(raw).parts:
            errors.append(f"unsafe artifact path: {raw}")
            continue
        resolved = (ROOT / raw).resolve()
        if ROOT not in resolved.parents and resolved != ROOT:
            errors.append(f"artifact escaped root: {raw}")
            continue
        path = ROOT / item["path"]
        if not path.is_file():
            errors.append(f"missing: {item['path']}")
            continue
        if path.stat().st_size != item.get("bytes"):
            errors.append(f"size mismatch: {item['path']}")
        if digest(path) != item.get("sha256"):
            errors.append(f"hash mismatch: {item['path']}")
    excluded = {
        "docs/research/ic-r0/evidence/review-manifest.json",
        "docs/research/ic-r0/evidence/review-manifest-check.json",
        "docs/research/ic-r0/evidence/review-bundle.json",
        "docs/research/ic-r0/evidence/verification.json",
        "docs/research/ic-r0/evidence/review-bundle-check.json",
    }
    evidence_files = {
        str(path.relative_to(ROOT))
        for path in (ROOT / "docs/research/ic-r0/evidence").iterdir()
        if path.is_file()
    } - excluded
    docs_files = {
        str(path.relative_to(ROOT))
        for path in (ROOT / "docs/research/ic-r0").rglob("*.md")
    }
    script_files = {
        str(path.relative_to(ROOT))
        for path in (ROOT / "scripts/ic-r0").iterdir()
        if path.is_file() and path.suffix in {".py", ".js", ".sh"}
    }
    research_files = {
        str(path.relative_to(ROOT))
        for path in (ROOT / "docs/research/ic-r0").rglob("*")
        if path.is_file()
        and path.name not in {
            "review-manifest.json",
            "review-manifest-check.json",
            "review-bundle.json",
            "review-bundle-check.json",
            "verification.json",
        }
        and path.name != ".DS_Store"
    }
    missing_research = sorted(research_files - set(paths))
    missing_scripts = sorted(script_files - set(paths))
    missing_docs = sorted(docs_files - set(paths))
    missing_evidence = sorted(evidence_files - set(paths))
    missing_required = REQUIRED - set(paths)
    if missing_required:
        errors.append(f"missing required artifacts: {sorted(missing_required)}")
    if missing_evidence:
        errors.append(f"missing evidence artifacts: {missing_evidence}")
    if missing_docs:
        errors.append(f"missing research documents: {missing_docs}")
    if missing_scripts:
        errors.append(f"missing audit scripts: {missing_scripts}")
    if missing_research:
        errors.append(f"missing research artifacts: {missing_research}")
    checks = {
        "status_simulated": document.get("status") == "SIMULATED",
        "external_validation_pending": document.get("external_validation") == "PENDING",
        "artifact_count": len(artifacts),
        "all_hashes_match": not any("hash mismatch" in error for error in errors),
        "no_missing_files": not any(error.startswith("missing:") for error in errors),
        "required_artifacts_present": not missing_required,
        "all_evidence_included": not missing_evidence,
        "all_docs_included": not missing_docs,
        "all_scripts_included": not missing_scripts,
        "all_research_files_included": not missing_research,
    }
    OUT.write_text(
        json.dumps(
            {
                "format": "ic-r0-review-manifest-check/0",
                "status": "OK" if not errors else "FAILED",
                "checks": checks,
                "errors": errors,
                "not_external_validation": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"IC-R0 review manifest OK: {len(artifacts)} artifacts, hashes match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
