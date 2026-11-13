#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a deterministic review manifest for the IC-R0 research package."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs/research/ic-r0/evidence/review-manifest.json"
ARTIFACTS = [
    ("docs/research/ic-r0/README.md", "scope and deliverables"),
    ("docs/research/ic-r0/institution-ir-0.md", "IR semantics"),
    ("docs/research/ic-r0/institution-ir.schema.json", "v0 schema"),
    ("docs/research/ic-r0/institution-ir-1-draft.schema.json", "v1-draft schema"),
    ("docs/research/ic-r0/examples/conflict.ir.json", "resolved-conflict IR fixture"),
    ("docs/research/ic-r0/invariants.md", "invariant registry"),
    ("docs/research/ic-r0/experiment-plan.md", "lab design and results"),
    ("docs/research/ic-r0/continuity.md", "continuity matrix"),
    ("docs/research/ic-r0/merge-semantics.md", "merge semantic preflight"),
    ("docs/research/ic-r0/portability.md", "portability experiment"),
    ("docs/research/ic-r0/external-validation-plan.md", "external-validation exit criteria"),
    ("docs/research/ic-r0/collective-grants.md", "collective grants"),
    ("docs/research/ic-r0/acceptance-report.md", "acceptance audit"),
    ("docs/research/ic-r0/verification.md", "verification runner"),
    (".github/workflows/research-ic-r0.yml", "research CI workflow"),
    ("docs/research/ic-r0/review-package.md", "external review package"),
    ("docs/research/ic-r0/review-bundle-check.md", "review bundle content check"),
    ("docs/research/ic-r0/review-runbook.md", "external-review runbook"),
    ("scripts/ic-r0/reproduce.sh", "one-command reproduction"),
    ("docs/research/ic-r0/user-study-protocol.md", "user-study protocol"),
    ("docs/research/ic-r0/external-contract.md", "external implementer contract"),
    ("docs/research/ic-r0/compiler-plan-vectors.json", "compiler contract vectors"),
    ("docs/research/ic-r0/tla-trace.md", "collective TLA trace conformance"),
    ("docs/research/ic-r0/tla-workshop-trace.md", "workshop TLA trace conformance"),
    ("docs/research/ic-r0/seed-sweep.md", "multi-seed property sweep"),
    ("docs/research/ic-r0/fuzz.md", "randomized adversarial sweep"),
    ("docs/research/ic-r0/fuzz-long.md", "extended randomized sweep"),
    ("docs/research/ic-r0/fuzz-multi.md", "multi-community merge/fission fuzz"),
    ("docs/research/ic-r0/fuzz-recovery.md", "portability/recovery fuzz"),
    ("docs/research/ic-r0/termination.md", "termination semantics"),
    ("docs/research/ic-r0/conflict-export.md", "offline conflict export"),
    ("docs/research/ic-r0/conflict-trace.md", "conflict TLA trace conformance"),
    ("docs/research/ic-r0/federation-trace.md", "federation trace audit"),
    ("docs/research/ic-r0/federation-export.md", "federation v1 export"),
    ("docs/research/ic-r0/fission-export.md", "fission successors export"),
    ("docs/research/ic-r0/exit-export.md", "exit retained-obligation export"),
    ("docs/research/ic-r0/export-coverage.md", "state-to-export coverage"),
    ("docs/research/ic-r0/export-mutations.md", "export consistency mutations"),
    ("docs/research/ic-r0/ir-semantics-parity.md", "Python/JS illegal-case parity"),
    ("docs/research/ic-r0/external-submission-example.md", "compiler submission example"),
    ("docs/research/ic-r0/external-submissions.md", "external submission intake"),
    ("docs/research/ic-r0/external-intake-selftest.md", "external intake self-test"),
    ("docs/research/ic-r0/docs-links.md", "documentation link audit"),
    ("docs/research/ic-r0/event-schema.md", "event trace structure"),
    ("docs/research/ic-r0/evidence-replay.md", "evidence replay"),
    ("docs/research/ic-r0/digest-links.md", "derived digest links"),
    ("docs/research/ic-r0/fuzz-federation.md", "federation fuzz"),
    ("docs/research/ic-r0/ci-consistency.md", "CI/document consistency"),
    ("docs/research/ic-r0/doc-claims.md", "documentation numeric claims"),
    ("docs/research/ic-r0/user-study-materials.md", "user-study materials"),
    ("docs/research/ic-r0/schema-strictness.md", "schema strictness"),
    ("docs/research/ic-r0/migrated-roundtrip.md", "migrated v1 roundtrip"),
    ("docs/research/ic-r0/research-isolation.md", "research isolation audit"),
    ("docs/research/ic-r0/status-consistency.md", "status consistency"),
    ("docs/research/ic-r0/reproduce-script.md", "reproduce script contract"),
    ("docs/research/ic-r0/rejection-codes.md", "rejection code registry"),
    ("docs/research/ic-r0/status-vocabulary.md", "evidence status vocabulary"),
    ("docs/research/ic-r0/merge-conflicts.md", "merge conflict preservation"),
    ("docs/research/ic-r0/founder-exit-gap.md", "founder-exit authority gap"),
    ("docs/research/ic-r0/external-submissions/README.md", "external submission instructions"),
    ("docs/research/ic-r0/examples/external-compiler-submission.json", "compiler submission example data"),
    ("docs/research/ic-r0/interactive-prototype.md", "interactive prototype"),
    ("docs/research/ic-r0/visual-prototype.md", "visual prototype"),
    ("docs/research/ic-r0/compiler.md", "Commons Compiler dry-run"),
    ("docs/research/ic-r0/compiler-plan.schema.json", "compiler plan schema"),
    ("docs/research/ic-r0/illegal-states.md", "illegal IR fixtures"),
    ("docs/research/ic-r0/evidence/ic-r0-evidence.json", "deterministic scenario evidence"),
    ("docs/research/ic-r0/evidence/acceptance.json", "acceptance artifact"),
    ("docs/research/ic-r0/evidence/traceability.json", "traceability artifact"),
    ("docs/research/ic-r0/evidence/ir-semantics.json", "independent IR audit"),
    ("docs/research/ic-r0/evidence/ir-cross-runtime.json", "Python/JS IR audit comparison"),
    ("docs/research/ic-r0/evidence/exported-workshop.ir.json", "exported workshop IR"),
    ("docs/research/ic-r0/evidence/domain-pack-conformance.json", "domain-pack conformance"),
    ("docs/research/ic-r0/evidence/tla-trace-conformance.json", "collective trace conformance"),
    ("docs/research/ic-r0/evidence/formal-evidence.json", "formal model/log consistency"),
    ("docs/research/ic-r0/evidence/tla-workshop-trace.json", "workshop trace conformance"),
    ("docs/research/ic-r0/evidence/external-contract-self-test.json", "external contract self-test"),
    ("docs/research/ic-r0/evidence/compiler-contract-self-test.json", "compiler contract self-test"),
    ("docs/research/ic-r0/evidence/seed-sweep.json", "multi-seed sweep artifact"),
    ("docs/research/ic-r0/evidence/fuzz.json", "randomized fuzz artifact"),
    ("docs/research/ic-r0/evidence/fuzz-long.json", "extended fuzz artifact"),
    ("docs/research/ic-r0/evidence/fuzz-multi.json", "multi-community fuzz artifact"),
    ("docs/research/ic-r0/evidence/fuzz-recovery.json", "recovery fuzz artifact"),
    ("docs/research/ic-r0/evidence/termination-semantics.json", "termination semantics artifact"),
    ("docs/research/ic-r0/evidence/user-study-protocol.json", "user-study protocol check"),
    ("docs/research/ic-r0/evidence/conflict-roundtrip.json", "conflict roundtrip artifact"),
    ("docs/research/ic-r0/evidence/conflict-trace.json", "conflict trace artifact"),
    ("docs/research/ic-r0/evidence/federation-trace.json", "federation trace artifact"),
    ("docs/research/ic-r0/evidence/federation-roundtrip.json", "federation roundtrip artifact"),
    ("docs/research/ic-r0/evidence/fission-roundtrip.json", "fission roundtrip artifact"),
    ("docs/research/ic-r0/evidence/exit-roundtrip.json", "exit roundtrip artifact"),
    ("docs/research/ic-r0/evidence/export-coverage.json", "state-to-export coverage artifact"),
    ("docs/research/ic-r0/evidence/visual-prototype.png", "visual prototype screenshot"),
    ("docs/research/ic-r0/evidence/compiler-conflicts.json", "compiler conflict plan artifact"),
    ("docs/research/ic-r0/evidence/compiler-plans.json", "compiler plan schema audit"),
    ("docs/research/ic-r0/evidence/tlc-conflict.log", "conflict TLA log"),
    ("docs/research/ic-r0/evidence/tlc-federation.log", "federation TLA log"),
    ("docs/research/ic-r0/evidence/alloy-conflict.log", "conflict Alloy log"),
    ("docs/research/ic-r0/evidence/illegal-ir-cases.json", "illegal IR fixture results"),
    ("docs/research/ic-r0/evidence/tlc-collective.log", "TLA+ collective log"),
    ("docs/research/ic-r0/evidence/tlc-workshop.log", "TLA+ workshop log"),
    ("docs/research/ic-r0/models/workshop.tla", "workshop TLA+ model"),
    ("docs/research/ic-r0/models/collective.tla", "collective TLA+ model"),
    ("docs/research/ic-r0/models/conflict.tla", "conflict TLA+ model"),
    ("docs/research/ic-r0/models/federation.tla", "federation TLA+ model"),
    ("docs/research/ic-r0/models/collective.als", "collective Alloy model"),
    ("docs/research/ic-r0/models/conflict.als", "conflict Alloy model"),
    ("scripts/ic-r0/ic_r0.py", "simulator and compiler"),
    ("scripts/ic-r0/check_traceability.py", "traceability audit"),
    ("scripts/ic-r0/check_acceptance.py", "acceptance audit"),
    ("scripts/ic-r0/check_ir_semantics.py", "IR semantic audit"),
    ("scripts/ic-r0/check_ir_semantics.js", "JavaScript IR semantic audit"),
    ("scripts/ic-r0/verify_all.py", "research verification runner"),
    ("scripts/ic-r0/check_tla_trace.py", "collective trace audit"),
    ("scripts/ic-r0/check_formal_evidence.py", "formal evidence audit"),
    ("scripts/ic-r0/check_tla_workshop_trace.py", "workshop trace audit"),
    ("scripts/ic-r0/check_external_contract.py", "external contract validator"),
    ("scripts/ic-r0/check_compiler_contract.py", "compiler contract validator"),
    ("scripts/ic-r0/check_seed_sweep.py", "multi-seed sweep"),
    ("scripts/ic-r0/check_fuzz.py", "randomized fuzz"),
    ("scripts/ic-r0/check_fuzz_long.py", "extended fuzz"),
    ("scripts/ic-r0/check_fuzz_multi.py", "multi-community fuzz"),
    ("scripts/ic-r0/check_fuzz_recovery.py", "recovery fuzz"),
    ("scripts/ic-r0/check_termination_semantics.py", "termination semantics audit"),
    ("scripts/ic-r0/check_user_study_protocol.py", "user-study protocol check"),
    ("scripts/ic-r0/check_conflict_roundtrip.py", "conflict roundtrip"),
    ("scripts/ic-r0/check_conflict_trace.py", "conflict trace audit"),
    ("scripts/ic-r0/check_federation_trace.py", "federation trace audit"),
    ("scripts/ic-r0/check_federation_roundtrip.py", "federation roundtrip audit"),
    ("scripts/ic-r0/check_fission_roundtrip.py", "fission roundtrip audit"),
    ("scripts/ic-r0/check_exit_roundtrip.py", "exit roundtrip audit"),
    ("scripts/ic-r0/check_export_coverage.py", "state-to-export coverage"),
    ("scripts/ic-r0/check_compiler_conflicts.py", "compiler conflict audit"),
    ("scripts/ic-r0/check_compiler_plan.py", "compiler plan schema audit"),
    ("scripts/ic-r0/check_illegal_states.py", "illegal IR fixtures"),
    ("scripts/ic-r0/build_review_package.py", "review manifest builder"),
]


DOCS_DIR = ROOT / "docs/research/ic-r0"
for path in sorted(DOCS_DIR.rglob("*.md")):
    relative = str(path.relative_to(ROOT))
    if not any(item[0] == relative for item in ARTIFACTS):
        ARTIFACTS.append((relative, "research document"))


RESEARCH_EXCLUDE_NAMES = {
    "review-manifest.json",
    "review-manifest-check.json",
    "review-bundle.json",
    "review-bundle-check.json",
    "verification.json",
}
for path in sorted((ROOT / "docs/research/ic-r0").rglob("*")):
    if not path.is_file() or path.name in RESEARCH_EXCLUDE_NAMES or path.name == ".DS_Store":
        continue
    relative = str(path.relative_to(ROOT))
    if not any(item[0] == relative for item in ARTIFACTS):
        ARTIFACTS.append((relative, "research artifact"))


SCRIPTS_DIR = ROOT / "scripts/ic-r0"
for path in sorted(SCRIPTS_DIR.iterdir()):
    if path.suffix not in {".py", ".js", ".sh"} or not path.is_file():
        continue
    relative = str(path.relative_to(ROOT))
    if not any(item[0] == relative for item in ARTIFACTS):
        ARTIFACTS.append((relative, "audit or test script"))


EVIDENCE_EXCLUDE = {
    "review-manifest.json",
    "review-manifest-check.json",
    "review-bundle.json",
    "verification.json",
    "review-bundle-check.json",
}
EVIDENCE_DIR = ROOT / "docs/research/ic-r0/evidence"
for path in sorted(EVIDENCE_DIR.iterdir()):
    if not path.is_file() or path.name in EVIDENCE_EXCLUDE:
        continue
    relative = str(path.relative_to(ROOT))
    if not any(item[0] == relative for item in ARTIFACTS):
        ARTIFACTS.append((relative, "evidence artifact"))


def sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    entries = []
    missing = []
    for relative, role in ARTIFACTS:
        path = ROOT / relative
        if not path.is_file():
            missing.append(relative)
            continue
        entries.append(
            {
                "path": relative,
                "role": role,
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
            }
        )
    if missing:
        print("missing review artifacts:", missing, file=sys.stderr)
        return 1
    document = {
        "format": "ic-r0-review-manifest/0",
        "status": "SIMULATED",
        "external_validation": "PENDING",
        "scope": "research artifacts only; no deployment authorization",
        "artifacts": entries,
        "review_questions": [
            "Are exit and retained-obligation semantics adequate for a voluntary institution?",
            "Is refusing automatic authority inheritance after fission/merge too strict or too weak?",
            "Do collective thresholds mean anything without signatures or identity verification?",
            "Is source-namespacing a sufficient answer to local-id collisions?",
            "Is collective-threshold founder-exit recovery an acceptable substitute for a pre-exit succession grant, and who bears the risk if the threshold cannot be reached?",
            "Which claims are only SIMULATED, and what would count as external validation?",
        ],
        "not_claimed": [
            "real-world validation",
            "legal or ethical correctness",
            "production readiness",
            "external interoperability",
        ],
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 review manifest: {len(entries)} artifacts, external_validation=PENDING")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
