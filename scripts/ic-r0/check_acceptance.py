#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit the IC-R0 evidence package against the research acceptance conditions."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ic-r0"))
import ic_r0  # noqa: E402

OUT = ROOT / "docs/research/ic-r0/evidence/acceptance.json"
TRACEABILITY = ROOT / "docs/research/ic-r0/evidence/traceability.json"
IR_SEMANTICS = ROOT / "docs/research/ic-r0/evidence/ir-semantics.json"
IR_CROSS_RUNTIME = ROOT / "docs/research/ic-r0/evidence/ir-cross-runtime.json"
EXTERNAL_SELFTEST = ROOT / "docs/research/ic-r0/evidence/external-contract-self-test.json"
TLA_TRACE = ROOT / "docs/research/ic-r0/evidence/tla-trace-conformance.json"
TLA_WORKSHOP_TRACE = ROOT / "docs/research/ic-r0/evidence/tla-workshop-trace.json"
SEED_SWEEP = ROOT / "docs/research/ic-r0/evidence/seed-sweep.json"
FUZZ = ROOT / "docs/research/ic-r0/evidence/fuzz.json"
FUZZ_LONG = ROOT / "docs/research/ic-r0/evidence/fuzz-long.json"
FUZZ_MULTI = ROOT / "docs/research/ic-r0/evidence/fuzz-multi.json"
FUZZ_RECOVERY = ROOT / "docs/research/ic-r0/evidence/fuzz-recovery.json"
TERMINATION = ROOT / "docs/research/ic-r0/evidence/termination-semantics.json"
USER_STUDY = ROOT / "docs/research/ic-r0/evidence/user-study-protocol.json"
FEDERATION_TRACE = ROOT / "docs/research/ic-r0/evidence/federation-trace.json"
FEDERATION_ROUNDTRIP = ROOT / "docs/research/ic-r0/evidence/federation-roundtrip.json"
FISSION_ROUNDTRIP = ROOT / "docs/research/ic-r0/evidence/fission-roundtrip.json"
EXIT_ROUNDTRIP = ROOT / "docs/research/ic-r0/evidence/exit-roundtrip.json"
EXPORT_COVERAGE = ROOT / "docs/research/ic-r0/evidence/export-coverage.json"
EXPORT_MUTATIONS = ROOT / "docs/research/ic-r0/evidence/export-consistency-mutations.json"
IR_SEMANTICS_PARITY = ROOT / "docs/research/ic-r0/evidence/ir-semantics-parity.json"
COMPILER_SUBMISSION_REFERENCE = ROOT / "docs/research/ic-r0/evidence/compiler-submission-reference.json"
EXTERNAL_SUBMISSIONS = ROOT / "docs/research/ic-r0/evidence/external-submissions.json"
EXTERNAL_INTAKE_SELFTEST = ROOT / "docs/research/ic-r0/evidence/external-intake-selftest.json"
FORMAL_EVIDENCE = ROOT / "docs/research/ic-r0/evidence/formal-evidence.json"
REVIEW_BUNDLE = ROOT / "docs/research/ic-r0/evidence/review-bundle.json"
REVIEW_BUNDLE_CHECK = ROOT / "docs/research/ic-r0/evidence/review-bundle-check.json"
DOCS_LINKS = ROOT / "docs/research/ic-r0/evidence/docs-links.json"
EVENT_SCHEMA = ROOT / "docs/research/ic-r0/evidence/event-schema.json"
EVIDENCE_REPLAY = ROOT / "docs/research/ic-r0/evidence/evidence-replay.json"
DIGEST_LINKS = ROOT / "docs/research/ic-r0/evidence/digest-links.json"
FUZZ_FEDERATION = ROOT / "docs/research/ic-r0/evidence/fuzz-federation.json"
CI_CONSISTENCY = ROOT / "docs/research/ic-r0/evidence/ci-consistency.json"
DOC_CLAIMS = ROOT / "docs/research/ic-r0/evidence/doc-claims.json"
USER_STUDY_MATERIALS = ROOT / "docs/research/ic-r0/evidence/user-study-materials.json"
SCHEMA_STRICTNESS = ROOT / "docs/research/ic-r0/evidence/schema-strictness.json"
MIGRATED_ROUNDTRIP = ROOT / "docs/research/ic-r0/evidence/migrated-roundtrip.json"
RESEARCH_ISOLATION = ROOT / "docs/research/ic-r0/evidence/research-isolation.json"
STATUS_CONSISTENCY = ROOT / "docs/research/ic-r0/evidence/status-consistency.json"
REPRODUCE_SCRIPT = ROOT / "docs/research/ic-r0/evidence/reproduce-script.json"
REJECTION_CODES = ROOT / "docs/research/ic-r0/evidence/rejection-codes.json"
STATUS_VOCABULARY = ROOT / "docs/research/ic-r0/evidence/status-vocabulary.json"
MERGE_CONFLICTS = ROOT / "docs/research/ic-r0/evidence/merge-conflicts.json"
MERGE_FEDERATION_GUARD = ROOT / "docs/research/ic-r0/evidence/merge-federation-guard.json"
FOUNDER_EXIT_GAP = ROOT / "docs/research/ic-r0/evidence/founder-exit-gap.json"
SUCCESSION_DESIGN = ROOT / "docs/research/ic-r0/evidence/succession-design.json"
S26_STATE_SPACE = ROOT / "docs/research/ic-r0/evidence/s26-state-space.json"
DOC_COUNTS = ROOT / "docs/research/ic-r0/evidence/doc-counts.json"
BRANCH_SCOPE = ROOT / "docs/research/ic-r0/evidence/branch-scope.json"
PATH_HYGIENE = ROOT / "docs/research/ic-r0/evidence/path-hygiene.json"
CONFLICT_ROUNDTRIP = ROOT / "docs/research/ic-r0/evidence/conflict-roundtrip.json"
CONFLICT_TRACE = ROOT / "docs/research/ic-r0/evidence/conflict-trace.json"
COMPILER_CONFLICTS = ROOT / "docs/research/ic-r0/evidence/compiler-conflicts.json"
COMPILER_PLANS = ROOT / "docs/research/ic-r0/evidence/compiler-plans.json"
COMPILER_CONTRACT = ROOT / "docs/research/ic-r0/evidence/compiler-contract-self-test.json"
ILLEGAL_IR = ROOT / "docs/research/ic-r0/evidence/illegal-ir-cases.json"
SEED = 20261114
ACCEPTANCE_REPORT = ROOT / "docs/research/ic-r0/acceptance-report.md"
EXTERNAL_PLAN = ROOT / "docs/research/ic-r0/external-validation-plan.md"
STATUS = ROOT / "docs/research/ic-r0/status.md"


def digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(ic_r0.canonical(value).encode()).hexdigest()


def main() -> int:
    first = ic_r0.evidence(SEED)
    second = ic_r0.evidence(SEED)
    assert ic_r0.canonical(first) == ic_r0.canonical(second), "same seed must be deterministic"
    scenarios = {item["name"]: item for item in first["scenarios"]}
    required_scenarios = {
        "machine-readable": "baseline",
        "lifecycle": "lifecycle_closure",
        "unauthorized": "unauthorized_transfer",
        "forged-consent": "forged_consent",
        "exit-obligation": "exit_with_obligation",
        "founder-exit": "founder_exit",
        "partition": "partition_conflict",
        "recovery": "recovery",
        "corrupt-recovery": "recovery_corrupt",
        "portability": "portability_migration",
        "merge": "merge_communities",
        "lab": "lab_run",
    }
    for label, name in required_scenarios.items():
        assert name in scenarios, f"missing scenario for {label}: {name}"
    assert all(all(item["invariants"].values()) for item in first["scenarios"]), "invariant failure"
    rejection_codes = {
        rejection["code"] for item in first["scenarios"] for rejection in item["rejections"]
    }
    for code in [
        "REJECTED_UNAUTHORIZED",
        "REJECTED_FORGED_CONSENT",
        "REJECTED_HISTORY_REWRITE",
        "BLOCKED_CORRUPT_HISTORY",
        "BLOCKED_CORRUPT_IMPORT",
    ]:
        assert code in rejection_codes, f"missing rejection evidence: {code}"
    compiler = first["compiler"]
    assert compiler["complete"]["status"] == "SIMULATION_PLAN_ONLY"
    assert compiler["complete"]["production_usable"] is False
    assert compiler["missing_exit"]["status"] == "REQUIRES_HUMAN_DECISION"
    assert compiler["unsupported_invariant"]["status"] == "UNSUPPORTED_INVARIANT"
    assert compiler["v1_draft"]["status"] == "SIMULATION_PLAN_ONLY"
    assert compiler["v1_draft"]["production_usable"] is False
    assert first["acceptance"]["same_seed_same_trace"]["status"] == "SATISFIED_IN_SIMULATION"

    ir_semantics = json.loads(IR_SEMANTICS.read_text())
    assert ir_semantics["status"] == "OK"
    assert ir_semantics["not_real_world_validation"] is True
    illegal_ir = json.loads(ILLEGAL_IR.read_text())
    assert illegal_ir["status"] == "OK"
    assert illegal_ir["case_count"] == len(illegal_ir["cases"])
    compiler_contract = json.loads(COMPILER_CONTRACT.read_text())
    assert compiler_contract["status"] == "OK"
    assert compiler_contract["negative_fixture_rejected"] is True
    compiler_plans = json.loads(COMPILER_PLANS.read_text())
    assert compiler_plans["status"] == "OK"
    assert compiler_plans["production_usable_always_false"] is True
    compiler_conflicts = json.loads(COMPILER_CONFLICTS.read_text())
    assert compiler_conflicts["status"] == "OK"
    assert compiler_conflicts["checks"]["production_usable_false"] is True
    conflict_trace = json.loads(CONFLICT_TRACE.read_text())
    assert conflict_trace["status"] == "OK"
    assert conflict_trace["negative_fixture_rejected"] is True
    conflict_roundtrip = json.loads(CONFLICT_ROUNDTRIP.read_text())
    assert conflict_roundtrip["status"] == "OK"
    assert conflict_roundtrip["not_real_world_validation"] is True
    path_hygiene = json.loads(PATH_HYGIENE.read_text())
    assert path_hygiene["status"] == "OK"
    branch_scope = json.loads(BRANCH_SCOPE.read_text())
    assert branch_scope["status"] in {"OK", "SKIPPED"}
    assert not branch_scope.get("outside_allowed")
    doc_counts = json.loads(DOC_COUNTS.read_text())
    assert doc_counts["status"] == "OK"
    s26_state_space = json.loads(S26_STATE_SPACE.read_text())
    assert s26_state_space["status"] == "OK"
    succession_design = json.loads(SUCCESSION_DESIGN.read_text())
    assert succession_design["status"] == "OK"
    founder_exit_gap = json.loads(FOUNDER_EXIT_GAP.read_text())
    assert founder_exit_gap["status"] == "OK"
    merge_federation_guard = json.loads(MERGE_FEDERATION_GUARD.read_text())
    assert merge_federation_guard["status"] == "OK"
    merge_conflicts = json.loads(MERGE_CONFLICTS.read_text())
    assert merge_conflicts["status"] == "OK"
    status_vocabulary = json.loads(STATUS_VOCABULARY.read_text())
    assert status_vocabulary["status"] == "OK"
    rejection_codes = json.loads(REJECTION_CODES.read_text())
    assert rejection_codes["status"] == "OK"
    reproduce_script = json.loads(REPRODUCE_SCRIPT.read_text())
    assert reproduce_script["status"] == "OK"
    status_consistency = json.loads(STATUS_CONSISTENCY.read_text())
    assert status_consistency["status"] == "OK"
    research_isolation = json.loads(RESEARCH_ISOLATION.read_text())
    assert research_isolation["status"] == "OK"
    migrated_roundtrip = json.loads(MIGRATED_ROUNDTRIP.read_text())
    assert migrated_roundtrip["status"] == "OK"
    schema_strictness = json.loads(SCHEMA_STRICTNESS.read_text())
    assert schema_strictness["status"] == "OK"
    user_study_materials = json.loads(USER_STUDY_MATERIALS.read_text())
    assert user_study_materials["status"] == "OK"
    assert user_study_materials["results_present"] is False
    doc_claims = json.loads(DOC_CLAIMS.read_text())
    assert doc_claims["status"] == "OK"
    ci_consistency = json.loads(CI_CONSISTENCY.read_text())
    assert ci_consistency["status"] == "OK"
    fuzz_federation = json.loads(FUZZ_FEDERATION.read_text())
    assert fuzz_federation["status"] == "OK"
    digest_links = json.loads(DIGEST_LINKS.read_text())
    assert digest_links["status"] == "OK"
    evidence_replay = json.loads(EVIDENCE_REPLAY.read_text())
    assert evidence_replay["status"] == "OK"
    event_schema = json.loads(EVENT_SCHEMA.read_text())
    assert event_schema["status"] == "OK"
    docs_links = json.loads(DOCS_LINKS.read_text())
    assert docs_links["status"] == "OK"
    review_bundle_check = json.loads(REVIEW_BUNDLE_CHECK.read_text())
    assert review_bundle_check["status"] == "OK"
    review_bundle = json.loads(REVIEW_BUNDLE.read_text())
    assert review_bundle["status"] == "OK"
    assert review_bundle["not_external_validation"] is True
    formal_evidence = json.loads(FORMAL_EVIDENCE.read_text())
    assert formal_evidence["status"] == "OK"
    assert len(formal_evidence["results"]) == 14
    intake_selftest = json.loads(EXTERNAL_INTAKE_SELFTEST.read_text())
    assert intake_selftest["status"] == "OK"
    external_submissions = json.loads(EXTERNAL_SUBMISSIONS.read_text())
    assert external_submissions["external_validation"] is False
    compiler_reference = json.loads(COMPILER_SUBMISSION_REFERENCE.read_text())
    assert compiler_reference["status"] == "OK"
    assert compiler_reference["checks"]["example_accepted"] is True
    semantics_parity = json.loads(IR_SEMANTICS_PARITY.read_text())
    assert semantics_parity["status"] == "OK"
    assert semantics_parity["case_count"] == 15
    export_mutations = json.loads(EXPORT_MUTATIONS.read_text())
    assert export_mutations["status"] == "OK"
    assert export_mutations["mutations"] == 12
    export_coverage = json.loads(EXPORT_COVERAGE.read_text())
    assert export_coverage["status"] == "OK"
    assert export_coverage["checks"]["all_state_fields_mapped"] is True
    exit_roundtrip = json.loads(EXIT_ROUNDTRIP.read_text())
    assert exit_roundtrip["status"] == "OK"
    assert exit_roundtrip["checks"]["retained_imported"] is True
    fission_roundtrip = json.loads(FISSION_ROUNDTRIP.read_text())
    assert fission_roundtrip["status"] == "OK"
    assert fission_roundtrip["checks"]["successors_have_no_authorities"] is True
    federation_roundtrip = json.loads(FEDERATION_ROUNDTRIP.read_text())
    assert federation_roundtrip["status"] == "OK"
    assert federation_roundtrip["checks"]["import_status_failed"] is True
    federation_trace = json.loads(FEDERATION_TRACE.read_text())
    assert federation_trace["status"] == "OK"
    assert federation_trace["negative_fixture_rejected"] is True
    user_study = json.loads(USER_STUDY.read_text())
    assert user_study["status"] == "OK"
    assert user_study["not_a_study_result"] is True
    termination = json.loads(TERMINATION.read_text())
    assert termination["status"] == "OK"
    assert termination["checks"]["open_obligation_retained"] is True
    fuzz_recovery = json.loads(FUZZ_RECOVERY.read_text())
    assert fuzz_recovery["status"] == "OK"
    assert fuzz_recovery["not_real_world_validation"] is True
    fuzz_multi = json.loads(FUZZ_MULTI.read_text())
    assert fuzz_multi["status"] == "OK"
    assert fuzz_multi["not_real_world_validation"] is True
    fuzz_long = json.loads(FUZZ_LONG.read_text())
    assert fuzz_long["status"] == "OK"
    assert fuzz_long["not_real_world_validation"] is True
    fuzz = json.loads(FUZZ.read_text())
    assert fuzz["status"] == "OK"
    assert fuzz["not_real_world_validation"] is True
    seed_sweep = json.loads(SEED_SWEEP.read_text())
    assert seed_sweep["status"] == "OK"
    assert seed_sweep["unique_lab_traces"] >= 2
    tla_workshop_trace = json.loads(TLA_WORKSHOP_TRACE.read_text())
    assert tla_workshop_trace["status"] == "OK"
    assert tla_workshop_trace["negative_fixture_rejected"] is True
    tla_trace = json.loads(TLA_TRACE.read_text())
    assert tla_trace["status"] == "OK"
    assert tla_trace["negative_fixture_rejected"] is True
    external_selftest = json.loads(EXTERNAL_SELFTEST.read_text())
    assert external_selftest["status"] == "OK"
    assert external_selftest["not_external_validation"] is True
    ir_cross = json.loads(IR_CROSS_RUNTIME.read_text())
    assert ir_cross["match"] is True
    assert ir_cross["not_external_validation"] is True
    traceability = json.loads(TRACEABILITY.read_text())
    assert traceability["coverage"]["unmapped_event_kinds"] == [], "unmapped event kinds"
    assert traceability["coverage"]["borrow_events_with_authorization"] > 0
    criteria = [
        {
            "id": "IC0-1",
            "requirement": "machine-readable five-person workshop",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["examples/workshop.ir.json", "institution-ir.schema.json", "validate_ir.py"],
        },
        {
            "id": "IC0-2",
            "requirement": "form, authorize, deliver, dispute, exit and dissolve in simulation",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["lifecycle_closure", "baseline"],
        },
        {
            "id": "IC0-3",
            "requirement": "operations traceable to rules and authorization assumptions",
            "status": "PARTIAL_SIMULATION",
            "evidence": ["compiler.complete.plan (event/authorization metadata)", "event trace", "authorization ids", "evidence/traceability.json"],
            "limit": "traceability is by recorded references, not cryptographic proof",
        },
        {
            "id": "IC0-4",
            "requirement": "explicitly reject unauthorized transfer and forged consent",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["unauthorized_transfer", "forged_consent"],
        },
        {
            "id": "IC0-5",
            "requirement": "preserve obligations without blocking exit indefinitely",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["exit_with_obligation", "TLA+ ExitLiveness under WF_vars(ExitAction)"],
        },
        {
            "id": "IC0-6",
            "requirement": "explainable state after founder exit or partition; blocked reasons",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": [
                "founder_exit",
                "founder_exit_collective_recovery",
                "partition_conflict",
                "recovery_corrupt",
            ],
        },
        {
            "id": "IC0-7",
            "requirement": "same seed reproduces the same trace",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["self-test canonical evidence equality", "lab_run seed check"],
        },
        {
            "id": "IC0-8",
            "requirement": "explicitly list model-only limits",
            "status": "SATISFIED_IN_SIMULATION",
            "evidence": ["scope", "limitations", "not_real_world_validation"],
        },
    ]
    assert [criterion["id"] for criterion in criteria] == [
        f"IC0-{index}" for index in range(1, 9)
    ], "acceptance criteria must be exactly IC0-1..IC0-8"
    by_id = {criterion["id"]: criterion for criterion in criteria}
    assert by_id["IC0-3"]["status"] == "PARTIAL_SIMULATION", "IC0-3 must remain partial"
    assert all(
        criterion["status"] in {"SATISFIED_IN_SIMULATION", "PARTIAL_SIMULATION"}
        for criterion in criteria
    ), "criteria may not claim real-world validation"
    external_plan = EXTERNAL_PLAN.read_text()
    status_text = STATUS.read_text()
    assert "EXTERNAL_VALIDATION_PENDING" in status_text, "status must keep external validation pending"
    assert "external-validation-plan.md" in status_text, "status must link the exit criteria"
    assert all(
        phrase in external_plan
        for phrase in (
            "Independent reproduction",
            "Independent implementation signal",
            "Reviewer answers",
            "User study",
            "What does not count",
            "EXTERNAL_VALIDATION_PENDING",
        )
    ), "external-validation exit criteria are incomplete"
    report = ACCEPTANCE_REPORT.read_text()
    assert f"scenario_count = {len(first['scenarios'])}" in report, "acceptance report scenario count is stale"
    report_rows = {
        line.split("|")[1].strip(): line
        for line in report.splitlines()
        if line.startswith("| IC0-") and line.count("|") >= 4
    }
    for criterion in criteria:
        row = report_rows.get(criterion["id"])
        assert row is not None, f"acceptance report missing {criterion['id']}"
        assert criterion["status"] in row, f"acceptance report status drift for {criterion['id']}"
    document = {
        "format": "ic-r0-acceptance/0",
        "seed": SEED,
        "status": "SIMULATED",
        "external_validation": "PENDING",
        "evidence_digest": digest(first),
        "criteria": criteria,
        "scenario_count": len(first["scenarios"]),
        "scenario_names": sorted(scenarios),
        "non_claims": [
            "not a formal Koinoweave gate",
            "not real-world validation",
            "not a legal or ethical proof",
        ],
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(
        f"IC-R0 acceptance audit OK: {len(criteria)} criteria, "
        f"{len(first['scenarios'])} scenarios, external_validation=PENDING"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
