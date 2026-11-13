#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run every IC-R0 research check and write a machine-readable summary."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs/research/ic-r0/evidence/verification.json"
CHECKS = [
    ("self-test", [sys.executable, "scripts/ic-r0/ic_r0.py", "--self-test"]),
    ("seed-sweep", [sys.executable, "scripts/ic-r0/check_seed_sweep.py"]),
    ("fuzz", [sys.executable, "scripts/ic-r0/check_fuzz.py"]),
    ("fuzz-long", [sys.executable, "scripts/ic-r0/check_fuzz_long.py"]),
    ("fuzz-multi", [sys.executable, "scripts/ic-r0/check_fuzz_multi.py"]),
    ("fuzz-recovery", [sys.executable, "scripts/ic-r0/check_fuzz_recovery.py"]),
    ("ir-migration", [sys.executable, "scripts/ic-r0/migrate_ir.py"]),
    ("ir-schema", [sys.executable, "scripts/ic-r0/validate_ir.py"]),
    ("ir-export", [sys.executable, "scripts/ic-r0/validate_export.py"]),
    ("export-coverage", [sys.executable, "scripts/ic-r0/check_export_coverage.py"]),
    ("export-mutations", [sys.executable, "scripts/ic-r0/check_export_mutations.py"]),
    ("ir-semantics", [sys.executable, "scripts/ic-r0/check_ir_semantics.py"]),
    ("ir-semantics-parity", [sys.executable, "scripts/ic-r0/check_ir_semantics_parity.py"]),
    ("conflict-roundtrip", [sys.executable, "scripts/ic-r0/check_conflict_roundtrip.py"]),
    ("federation-roundtrip", [sys.executable, "scripts/ic-r0/check_federation_roundtrip.py"]),
    ("fission-roundtrip", [sys.executable, "scripts/ic-r0/check_fission_roundtrip.py"]),
    ("exit-roundtrip", [sys.executable, "scripts/ic-r0/check_exit_roundtrip.py"]),
    ("compiler-conflicts", [sys.executable, "scripts/ic-r0/check_compiler_conflicts.py"]),
    ("compiler-plan-schema", [sys.executable, "scripts/ic-r0/check_compiler_plan.py"]),
    ("ir-cross-runtime", [sys.executable, "scripts/ic-r0/check_ir_cross_runtime.py"]),
    ("ir-illegal-states", [sys.executable, "scripts/ic-r0/check_illegal_states.py"]),
    ("traceability", [sys.executable, "scripts/ic-r0/check_traceability.py"]),
    ("tla-trace", [sys.executable, "scripts/ic-r0/check_tla_trace.py"]),
    ("formal-evidence", [sys.executable, "scripts/ic-r0/check_formal_evidence.py"]),
    ("tla-workshop-trace", [sys.executable, "scripts/ic-r0/check_tla_workshop_trace.py"]),
    ("federation-trace", [sys.executable, "scripts/ic-r0/check_federation_trace.py"]),
    ("conflict-trace", [sys.executable, "scripts/ic-r0/check_conflict_trace.py"]),
    ("termination-semantics", [sys.executable, "scripts/ic-r0/check_termination_semantics.py"]),
    ("acceptance", [sys.executable, "scripts/ic-r0/check_acceptance.py"]),
    ("domain-conformance", [sys.executable, "scripts/ic-r0/check_domain_conformance.py"]),
    ("ui-accessibility", [sys.executable, "scripts/ic-r0/test_ui_accessibility.py"]),
    ("ui-keyboard", ["node", "scripts/ic-r0/test_ui_keyboard.js"]),
    ("ui-model", ["node", "scripts/ic-r0/test_visual_model.js"]),
    ("external-contract-self-test", [sys.executable, "scripts/ic-r0/check_external_contract.py", "--self-test"]),
    ("compiler-contract-self-test", [sys.executable, "scripts/ic-r0/check_compiler_contract.py", "--self-test"]),
    ("compiler-submission-reference", [sys.executable, "scripts/ic-r0/check_compiler_submission_reference.py"]),
    ("external-submissions", [sys.executable, "scripts/ic-r0/check_external_submissions.py"]),
    ("external-intake-selftest", [sys.executable, "scripts/ic-r0/check_external_intake.py"]),
    ("review-manifest", [sys.executable, "scripts/ic-r0/build_review_package.py"]),
    ("review-manifest-check", [sys.executable, "scripts/ic-r0/check_review_manifest.py"]),
    ("review-bundle", [sys.executable, "scripts/ic-r0/build_review_bundle.py"]),
    ("review-bundle-check", [sys.executable, "scripts/ic-r0/check_review_bundle.py"]),
    ("docs-links", [sys.executable, "scripts/ic-r0/check_docs_links.py"]),
    ("event-schema", [sys.executable, "scripts/ic-r0/check_event_schema.py"]),
    ("evidence-replay", [sys.executable, "scripts/ic-r0/check_evidence_replay.py"]),
    ("digest-links", [sys.executable, "scripts/ic-r0/check_digest_links.py"]),
    ("fuzz-federation", [sys.executable, "scripts/ic-r0/check_fuzz_federation.py"]),
    ("ci-consistency", [sys.executable, "scripts/ic-r0/check_ci_consistency.py"]),
    ("doc-claims", [sys.executable, "scripts/ic-r0/check_doc_claims.py"]),
    ("user-study-materials", [sys.executable, "scripts/ic-r0/check_user_study_materials.py"]),
    ("schema-strictness", [sys.executable, "scripts/ic-r0/check_schema_strictness.py"]),
    ("migrated-roundtrip", [sys.executable, "scripts/ic-r0/check_migrated_roundtrip.py"]),
    ("research-isolation", [sys.executable, "scripts/ic-r0/check_research_isolation.py"]),
    ("status-consistency", [sys.executable, "scripts/ic-r0/check_status_consistency.py"]),
    ("reproduce-script", [sys.executable, "scripts/ic-r0/check_reproduce_script.py"]),
    ("rejection-codes", [sys.executable, "scripts/ic-r0/check_rejection_codes.py"]),
    ("status-vocabulary", [sys.executable, "scripts/ic-r0/check_status_vocabulary.py"]),
    ("merge-conflicts", [sys.executable, "scripts/ic-r0/check_merge_conflicts.py"]),
    ("merge-federation-guard", [sys.executable, "scripts/ic-r0/check_merge_federation_guard.py"]),
    ("founder-exit-gap", [sys.executable, "scripts/ic-r0/check_founder_exit_gap.py"]),
    ("succession-design", [sys.executable, "scripts/ic-r0/check_succession_design.py"]),
    ("s26-state-space", [sys.executable, "scripts/ic-r0/check_s26_state_space.py"]),
    ("doc-counts", [sys.executable, "scripts/ic-r0/check_doc_counts.py"]),
    ("branch-scope", [sys.executable, "scripts/ic-r0/check_branch_scope.py"]),
    ("path-hygiene", [sys.executable, "scripts/ic-r0/check_path_hygiene.py"]),
    ("user-study-protocol", [sys.executable, "scripts/ic-r0/check_user_study_protocol.py"]),
]


def main() -> int:
    results = []
    for name, command in CHECKS:
        process = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        output = (process.stdout + process.stderr).strip().splitlines()
        results.append(
            {
                "name": name,
                "command": " ".join(command),
                "ok": process.returncode == 0,
                "returncode": process.returncode,
                "last_line": output[-1][:500] if output else "",
            }
        )
    failed = [item for item in results if not item["ok"]]
    document = {
        "format": "ic-r0-verification/0",
        "status": "OK" if not failed else "FAILED",
        "checks": results,
        "scope": "SIMULATION_ONLY; local research checks",
        "external_validation": "PENDING",
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"IC-R0 verification: {len(results) - len(failed)}/{len(results)} checks passed")
    for item in failed:
        print(f"- FAILED {item['name']}: {item['last_line']}", file=sys.stderr)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
