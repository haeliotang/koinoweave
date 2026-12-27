// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

use sha2::{Digest, Sha256};

/// Builds a deterministic `sha256:<64 lowercase hex>` digest string for tests.
fn digest(n: u16) -> String {
    format!("sha256:{n:064x}")
}

fn is_sha256_prefixed_hex(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn quota(capability_id: &str, capability_digest: &str) -> CapabilityQuota {
    CapabilityQuota {
        capability_id: capability_id.to_owned(),
        capability_digest: capability_digest.to_owned(),
        resource_class: "FOOD".to_owned(),
        unit: "RATION".to_owned(),
        maximum_quantity: 100,
        maximum_offline_uses: 10,
        minimum_witnesses: 0,
        not_before_unix: 1_000,
        expires_at_unix: 2_000,
    }
}

fn receipt(
    receipt_id: &str,
    receipt_digest: &str,
    capability_digest: &str,
    operation_id: &str,
    quantity: u64,
) -> ReceiptObservation {
    ReceiptObservation {
        receipt_id: receipt_id.to_owned(),
        receipt_digest: receipt_digest.to_owned(),
        capability_digest: capability_digest.to_owned(),
        operation_id: operation_id.to_owned(),
        quantity,
        resource_class: "FOOD".to_owned(),
        unit: "RATION".to_owned(),
        executor_identity_id: "executor-test".to_owned(),
        executed_at_unix: 1_500,
        time_confidence: "TRUSTED_ANCHOR".to_owned(),
        effective_witness_count: 2,
        execution_status: "LOCALLY_COMPLETED".to_owned(),
        source: ReceiptSource::Local,
    }
}

/// Nothing was refused.
fn report_of(
    quotas: &[CapabilityQuota],
    receipts: &[ReceiptObservation],
    generated_at_unix: i64,
) -> ReconciliationReport {
    let report = reconcile(
        quotas,
        receipts,
        &RefusedReceipts::default(),
        generated_at_unix,
    );
    assert!(report.is_consistent());
    report
}

fn capability<'a>(
    report: &'a ReconciliationReport,
    capability_digest: &str,
) -> &'a CapabilityReconciliation {
    report
        .capabilities
        .iter()
        .find(|capability| capability.capability_digest == capability_digest)
        .unwrap_or_else(|| panic!("no capability entry for digest {capability_digest}"))
}

/// Returns the single conflict of `kind`, asserting there is exactly one across the report.
fn single_conflict(report: &ReconciliationReport, kind: ConflictKind) -> &Conflict {
    let mut matching = report
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter())
        .filter(|conflict| conflict.kind == kind);
    let conflict = matching
        .next()
        .unwrap_or_else(|| panic!("expected a {} conflict", kind.as_str()));
    assert!(
        matching.next().is_none(),
        "expected exactly one {} conflict",
        kind.as_str()
    );
    conflict
}

/// Independent reference implementation of the documented length-prefixed field hashing.
fn length_prefixed_sha256(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[test]
fn empty_input_reports_zero_observations() {
    let report = report_of(&[], &[], 1_700_000_000);
    assert_eq!(report.generated_at_unix, 1_700_000_000);
    assert_eq!(report.receipts_observed, 0);
    assert_eq!(report.conflicts_total, 0);
    assert!(report.capabilities.is_empty());
    assert!(is_sha256_prefixed_hex(&report.digest));
    assert_eq!(report, report_of(&[], &[], 1_700_000_000));
}

#[test]
fn quota_without_receipts_is_no_conflict_and_not_settlement() {
    let capability_digest = digest(0xA);
    let report = report_of(&[quota("cap-a", &capability_digest)], &[], 42);

    assert_eq!(report.receipts_observed, 0);
    assert_eq!(report.conflicts_total, 0);
    assert_eq!(report.capabilities.len(), 1);
    let entry = &report.capabilities[0];
    assert_eq!(entry.capability_id, "cap-a");
    assert_eq!(entry.capability_digest, capability_digest);
    assert_eq!(entry.receipts_observed, 0);
    assert_eq!(entry.total_quantity, 0);
    assert_eq!(entry.status, ObservedSetStatus::NoConflictDetected);
    assert_eq!(entry.status.as_str(), "NO_CONFLICT_DETECTED");
    assert!(entry.conflicts.is_empty());
    assert!(is_sha256_prefixed_hex(&entry.digest));
    assert_eq!(
        report,
        report_of(&[quota("cap-a", &capability_digest)], &[], 42)
    );
}

/// Compile-level proof that the provisional status model has no final-settlement state.
///
/// The `match` below is exhaustive and deliberately has no wildcard arm. Adding a `Settled`
/// variant to [`ObservedSetStatus`] therefore fails to compile, forcing an explicit design
/// decision instead of silently gaining a final-settlement state.
#[test]
fn observed_set_status_has_no_settled_variant() {
    fn provisional_vocabulary(status: ObservedSetStatus) -> &'static str {
        match status {
            ObservedSetStatus::NoConflictDetected => "no conflict in this observed set",
            ObservedSetStatus::ConflictsPendingReview => "conflicts preserved for review",
        }
    }

    assert_eq!(
        provisional_vocabulary(ObservedSetStatus::NoConflictDetected),
        "no conflict in this observed set"
    );
    assert_eq!(
        provisional_vocabulary(ObservedSetStatus::ConflictsPendingReview),
        "conflicts preserved for review"
    );
    assert_eq!(
        ObservedSetStatus::NoConflictDetected.as_str(),
        "NO_CONFLICT_DETECTED"
    );
    assert_eq!(
        ObservedSetStatus::ConflictsPendingReview.as_str(),
        "CONFLICTS_PENDING_REVIEW"
    );
}

#[test]
fn consistent_receipts_report_no_conflict() {
    let capability_digest = digest(0xB);
    let mut quota = quota("cap-b", &capability_digest);
    quota.maximum_quantity = 10;
    quota.maximum_offline_uses = 3;
    quota.minimum_witnesses = 1;

    let mut first = receipt("receipt-1", &digest(1), &capability_digest, "op-1", 3);
    first.executed_at_unix = 1_500;
    let mut second = receipt("receipt-2", &digest(2), &capability_digest, "op-2", 4);
    second.executed_at_unix = 1_600;
    let receipts = [first, second];

    let report = report_of(&[quota.clone()], &receipts, 1_234);
    assert_eq!(report.receipts_observed, 2);
    assert_eq!(report.conflicts_total, 0);
    let entry = capability(&report, &capability_digest);
    assert_eq!(entry.receipts_observed, 2);
    assert_eq!(entry.total_quantity, 7);
    assert_eq!(entry.status, ObservedSetStatus::NoConflictDetected);
    assert!(entry.conflicts.is_empty());
    assert!(is_sha256_prefixed_hex(&entry.digest));
    assert_eq!(report, report_of(&[quota], &receipts, 1_234));
}

#[test]
fn over_quantity_is_critical() {
    let capability_digest = digest(0xC);
    let mut quota = quota("cap-c", &capability_digest);
    quota.maximum_quantity = 5;
    quota.maximum_offline_uses = 10;

    let receipts = [
        receipt("receipt-1", &digest(1), &capability_digest, "op-1", 3),
        receipt("receipt-2", &digest(2), &capability_digest, "op-2", 4),
    ];
    let report = report_of(&[quota], &receipts, 0);

    assert_eq!(report.conflicts_total, 1);
    let conflict = single_conflict(&report, ConflictKind::OverQuantity);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 7);
    assert_eq!(conflict.limit, 5);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
    assert_eq!(conflict_code(conflict.kind), "KW-3008");
    assert_eq!(
        capability(&report, &capability_digest).status,
        ObservedSetStatus::ConflictsPendingReview
    );
    assert!(conflict.detail.contains('7'), "detail: {}", conflict.detail);
    assert!(conflict.detail.contains('5'), "detail: {}", conflict.detail);
}

#[test]
fn over_use_is_critical() {
    let capability_digest = digest(0xD);
    let mut quota = quota("cap-d", &capability_digest);
    quota.maximum_quantity = 100;
    quota.maximum_offline_uses = 1;

    let receipts = [
        receipt("receipt-1", &digest(1), &capability_digest, "op-1", 1),
        receipt("receipt-2", &digest(2), &capability_digest, "op-2", 1),
    ];
    let report = report_of(&[quota], &receipts, 0);

    assert_eq!(report.conflicts_total, 1);
    let conflict = single_conflict(&report, ConflictKind::OverUse);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 2);
    assert_eq!(conflict.limit, 1);
    assert_eq!(conflict_code(conflict.kind), "KW-3007");
    assert_eq!(
        capability(&report, &capability_digest).status,
        ObservedSetStatus::ConflictsPendingReview
    );
}

#[test]
fn duplicate_receipt_digest_preserves_both_observations() {
    let capability_digest = digest(0xE);
    let mut quota = quota("cap-e", &capability_digest);
    quota.maximum_quantity = 100;
    quota.maximum_offline_uses = 10;

    let shared_receipt_digest = digest(0xEE);
    let receipts = [
        receipt(
            "receipt-b",
            &shared_receipt_digest,
            &capability_digest,
            "op-1",
            1,
        ),
        receipt(
            "receipt-a",
            &shared_receipt_digest,
            &capability_digest,
            "op-2",
            2,
        ),
    ];
    let report = report_of(&[quota], &receipts, 0);

    assert_eq!(report.conflicts_total, 1);
    let conflict = single_conflict(&report, ConflictKind::DuplicateReceiptDigest);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 2);
    assert_eq!(conflict.limit, 1);
    // A receipt is identified by its digest, so there is one; both observations are preserved.
    assert_eq!(conflict.receipt_digests, [shared_receipt_digest]);
    assert_eq!(conflict_code(conflict.kind), "KW-3010");
    let entry = capability(&report, &capability_digest);
    assert_eq!(entry.receipts_observed, 2, "duplicates are not dropped");
    assert_eq!(entry.total_quantity, 3);
}

#[test]
fn duplicate_operation_is_critical() {
    let capability_digest = digest(0xF);
    let mut quota = quota("cap-f", &capability_digest);
    quota.maximum_quantity = 100;
    quota.maximum_offline_uses = 10;

    let receipts = [
        receipt("receipt-1", &digest(1), &capability_digest, "op-shared", 1),
        receipt("receipt-2", &digest(2), &capability_digest, "op-shared", 1),
    ];
    let report = report_of(&[quota], &receipts, 0);

    assert_eq!(report.conflicts_total, 1);
    let conflict = single_conflict(&report, ConflictKind::DuplicateOperation);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 2);
    assert_eq!(conflict.limit, 1);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
    assert_eq!(conflict_code(conflict.kind), "KW-3009");
    assert!(conflict.detail.contains("op-shared"), "{}", conflict.detail);
}

#[test]
fn time_anomaly_is_warning_and_unverified_inside_window_is_not_flagged() {
    let capability_digest = digest(0x10);
    let mut quota = quota("cap-g", &capability_digest);
    quota.not_before_unix = 1_000;
    quota.expires_at_unix = 2_000;

    let mut before = receipt("receipt-before", &digest(1), &capability_digest, "op-1", 1);
    before.executed_at_unix = 999;
    let mut after = receipt("receipt-after", &digest(2), &capability_digest, "op-2", 1);
    after.executed_at_unix = 2_001;
    let mut unverified_inside = receipt(
        "receipt-unverified",
        &digest(3),
        &capability_digest,
        "op-3",
        1,
    );
    unverified_inside.executed_at_unix = 1_500;
    unverified_inside.time_confidence = "UNVERIFIED".to_owned();

    let report = report_of(&[quota], &[before, after, unverified_inside], 0);
    assert_eq!(report.conflicts_total, 1);
    let conflict = single_conflict(&report, ConflictKind::TimeAnomaly);
    assert_eq!(
        conflict.severity,
        Severity::Warning,
        "unreliable time is evidence for review, not proof of fraud"
    );
    assert_eq!(conflict.observed, 2);
    assert_eq!(conflict.limit, 0);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
    assert_eq!(conflict_code(conflict.kind), "KW-3006");
    assert!(conflict.detail.contains("Warning"), "{}", conflict.detail);
}

#[test]
fn witness_shortfall_is_warning_and_zero_minimum_is_enforced() {
    let capability_digest = digest(0x11);
    let mut quota = quota("cap-h", &capability_digest);
    quota.minimum_witnesses = 2;

    let mut pending = receipt("receipt-pending", &digest(1), &capability_digest, "op-1", 1);
    pending.effective_witness_count = 1;
    pending.execution_status = "PENDING_REVIEW".to_owned();
    let mut uncorroborated = receipt("receipt-zero", &digest(2), &capability_digest, "op-2", 1);
    uncorroborated.effective_witness_count = 0;

    let report = report_of(
        &[quota.clone()],
        &[pending.clone(), uncorroborated.clone()],
        0,
    );
    let conflict = single_conflict(&report, ConflictKind::WitnessShortfall);
    assert_eq!(conflict.severity, Severity::Warning);
    assert_eq!(conflict.observed, 0, "lowest effective witness count");
    assert_eq!(conflict.limit, 2);
    assert_eq!(
        conflict.receipt_digests,
        [digest(1), digest(2)],
        "digests are sorted"
    );
    assert_eq!(conflict_code(conflict.kind), "KW-3005");
    assert!(
        conflict.detail.contains("PENDING_REVIEW"),
        "detail should note pending-review status: {}",
        conflict.detail
    );

    // With a zero witness minimum, shortfalls are not a conflict.
    quota.minimum_witnesses = 0;
    let report = report_of(&[quota], &[pending, uncorroborated], 0);
    assert_eq!(report.conflicts_total, 0);
    assert_eq!(
        capability(&report, &capability_digest).status,
        ObservedSetStatus::NoConflictDetected
    );
}

#[test]
fn resource_mismatch_is_critical() {
    let capability_digest = digest(0x12);
    let mut quota = quota("cap-i", &capability_digest);
    quota.resource_class = "FOOD".to_owned();
    quota.unit = "RATION".to_owned();

    let mut mismatched = receipt(
        "receipt-mismatch",
        &digest(1),
        &capability_digest,
        "op-1",
        1,
    );
    mismatched.resource_class = "WATER".to_owned();
    mismatched.unit = "LITER".to_owned();
    // Correct resource: must not be flagged.
    let matching = receipt("receipt-match", &digest(2), &capability_digest, "op-2", 1);

    let report = report_of(&[quota], &[mismatched, matching], 0);
    let conflict = single_conflict(&report, ConflictKind::ResourceMismatch);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 1);
    assert_eq!(conflict.limit, 0);
    assert_eq!(conflict.receipt_digests, [digest(1)]);
    assert_eq!(conflict_code(conflict.kind), "KW-3012");
    assert!(
        conflict.detail.contains("FOOD/RATION") && conflict.detail.contains("WATER/LITER"),
        "{}",
        conflict.detail
    );
}

#[test]
fn unknown_capability_receipts_are_preserved_under_synthetic_entry() {
    let known_digest = digest(0x13);
    let unknown_digest = digest(0x14);
    let quota = quota("cap-known", &known_digest);

    let receipts = [
        receipt("receipt-u1", &digest(1), &unknown_digest, "op-u1", 2),
        receipt("receipt-u2", &digest(2), &unknown_digest, "op-u2", 3),
    ];
    let report = report_of(&[quota], &receipts, 0);

    assert_eq!(
        report.receipts_observed, 2,
        "unknown receipts are processed"
    );
    assert_eq!(report.conflicts_total, 1);
    assert_eq!(report.capabilities.len(), 2);

    let known = capability(&report, &known_digest);
    assert_eq!(known.status, ObservedSetStatus::NoConflictDetected);
    assert_eq!(known.receipts_observed, 0);

    let unknown = capability(&report, &unknown_digest);
    assert_eq!(unknown.capability_id, format!("unknown:{unknown_digest}"));
    assert_eq!(unknown.receipts_observed, 2);
    assert_eq!(
        unknown.total_quantity, 5,
        "unknown receipt quantities are kept"
    );
    assert_eq!(unknown.status, ObservedSetStatus::ConflictsPendingReview);
    assert_eq!(unknown.conflicts.len(), 1);
    let conflict = &unknown.conflicts[0];
    assert_eq!(conflict.kind, ConflictKind::UnknownCapability);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.observed, 2);
    assert_eq!(conflict.limit, 0);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
    assert_eq!(conflict_code(conflict.kind), "KW-3003");
    assert!(
        conflict.detail.contains(&unknown_digest),
        "{}",
        conflict.detail
    );
}

fn rich_input() -> (Vec<CapabilityQuota>, Vec<ReceiptObservation>) {
    let digest_a = digest(0x20);
    let digest_b = digest(0x21);
    let digest_unknown = digest(0x22);

    let mut quota_a = quota("cap-a", &digest_a);
    quota_a.maximum_quantity = 5;
    quota_a.maximum_offline_uses = 2;
    quota_a.minimum_witnesses = 2;
    quota_a.not_before_unix = 1_000;
    quota_a.expires_at_unix = 2_000;
    let quota_b = quota("cap-b", &digest_b);

    let mut r1 = receipt("receipt-r1", &digest(0x31), &digest_a, "op-r1", 2);
    r1.effective_witness_count = 1;
    let mut r2 = receipt("receipt-r2", &digest(0x32), &digest_a, "op-r2", 4);
    r2.executed_at_unix = 300;
    let mut r3 = receipt("receipt-r3", &digest(0x33), &digest_a, "op-r3", 1);
    r3.resource_class = "WATER".to_owned();
    r3.unit = "LITER".to_owned();
    // Same receipt digest as r2: duplicate observation.
    let r4 = receipt("receipt-r4", &digest(0x32), &digest_a, "op-r4", 1);
    // Unknown capability receipts.
    let u1 = receipt("receipt-u1", &digest(0x41), &digest_unknown, "op-u1", 2);
    let u2 = receipt("receipt-u2", &digest(0x42), &digest_unknown, "op-u2", 1);

    (vec![quota_b, quota_a], vec![r1, r2, r3, r4, u1, u2])
}

#[test]
fn input_order_permutation_does_not_change_the_report() {
    let (quotas, receipts) = rich_input();
    let generated_at = 1_700_000_123;

    let baseline = report_of(&quotas, &receipts, generated_at);

    let mut reversed_receipts = receipts.clone();
    reversed_receipts.reverse();
    assert_eq!(
        baseline,
        report_of(&quotas, &reversed_receipts, generated_at)
    );

    let mut reversed_quotas = quotas.clone();
    reversed_quotas.reverse();
    assert_eq!(
        baseline,
        report_of(&reversed_quotas, &receipts, generated_at)
    );

    // Interleave: rotate the receipt list by three positions.
    let mut rotated_receipts = receipts.clone();
    rotated_receipts.rotate_left(3);
    assert_eq!(
        baseline,
        report_of(&quotas, &rotated_receipts, generated_at)
    );

    // The rich input must actually contain several distinct conflict kinds.
    let kinds: BTreeSet<ConflictKind> = baseline
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter().map(|conflict| conflict.kind))
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            ConflictKind::OverQuantity,
            ConflictKind::OverUse,
            ConflictKind::DuplicateReceiptDigest,
            ConflictKind::TimeAnomaly,
            ConflictKind::WitnessShortfall,
            ConflictKind::ResourceMismatch,
            ConflictKind::UnknownCapability,
        ])
    );

    // Capabilities and conflicts are deterministically ordered.
    for pair in baseline.capabilities.windows(2) {
        assert!(
            (
                pair[0].capability_digest.as_str(),
                pair[0].capability_id.as_str()
            ) <= (
                pair[1].capability_digest.as_str(),
                pair[1].capability_id.as_str()
            )
        );
    }
    for capability in &baseline.capabilities {
        for pair in capability.conflicts.windows(2) {
            assert!(
                (pair[0].kind, pair[0].conflict_id.as_str())
                    <= (pair[1].kind, pair[1].conflict_id.as_str())
            );
        }
    }
}

#[test]
fn duplicate_quota_digests_are_resolved_deterministically() {
    let shared_digest = digest(0x50);
    let first = quota("z-cap", &shared_digest);
    let second = quota("a-cap", &shared_digest);
    let generated_at = 7;

    let forward = report_of(&[first.clone(), second.clone()], &[], generated_at);
    let backward = report_of(&[second, first], &[], generated_at);
    assert_eq!(forward, backward);
    assert_eq!(forward.capabilities.len(), 1);
    assert_eq!(forward.capabilities[0].capability_id, "a-cap");
}

#[test]
fn generated_at_is_part_of_the_report_digest() {
    let capability_digest = digest(0x51);
    let receipts = [receipt(
        "receipt-1",
        &digest(1),
        &capability_digest,
        "op-1",
        1,
    )];
    let first = report_of(&[quota("cap", &capability_digest)], &receipts, 10);
    let second = report_of(&[quota("cap", &capability_digest)], &receipts, 11);
    assert_eq!(first.capabilities, second.capabilities);
    assert_ne!(first.digest, second.digest);
    assert_eq!(first.generated_at_unix, 10);
    assert_eq!(second.generated_at_unix, 11);
}

#[test]
fn conflict_id_uses_the_documented_pipe_delimited_format() {
    let capability_digest = digest(0x60);
    let mut quota = quota("cap", &capability_digest);
    quota.maximum_quantity = 1;
    let receipts = [
        receipt("receipt-a", &digest(2), &capability_digest, "op-a", 1),
        receipt("receipt-b", &digest(1), &capability_digest, "op-b", 1),
    ];
    let report = report_of(&[quota], &receipts, 0);
    let conflict = single_conflict(&report, ConflictKind::OverQuantity);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);

    let payload = format!(
        "kw-conflict-v2|{capability_digest}|OVER_QUANTITY|{}|{}|{}",
        conflict.receipt_digests.join(","),
        conflict.observed,
        conflict.limit
    );
    let expected = format!("sha256:{}", hex::encode(Sha256::digest(payload.as_bytes())));
    assert_eq!(conflict.conflict_id, expected);
}

#[test]
fn capability_and_report_digests_use_length_prefixed_fields() {
    let capability_digest = digest(0x61);
    let mut quota = quota("cap", &capability_digest);
    quota.maximum_quantity = 10;
    let receipts = [
        receipt("receipt-1", &digest(1), &capability_digest, "op-1", 3),
        receipt("receipt-2", &digest(2), &capability_digest, "op-2", 4),
    ];
    let generated_at = 99;
    let report = report_of(&[quota], &receipts, generated_at);

    let entry = capability(&report, &capability_digest);
    assert_eq!(entry.status, ObservedSetStatus::NoConflictDetected);
    let expected_entry_digest = length_prefixed_sha256(&[
        "kw-reconciliation-capability-v2",
        &entry.capability_id,
        &entry.capability_digest,
        "2",
        "7",
        "NO_CONFLICT_DETECTED",
    ]);
    assert_eq!(entry.digest, expected_entry_digest);

    let expected_report_digest = length_prefixed_sha256(&[
        "kw-reconciliation-report-v2",
        &generated_at.to_string(),
        "2",
        "0",
        &entry.capability_digest,
        &entry.capability_id,
        "2",
        "7",
        "NO_CONFLICT_DETECTED",
        &entry.digest,
        "0",
        "0",
        &report.unaccepted_digest,
    ]);
    assert_eq!(report.digest, expected_report_digest);
    let none = length_prefixed_sha256(&["kw-unaccepted-receipts-v1", "0"]);
    assert_eq!(report.unaccepted_digest, none);
    let one = UnacceptedReceipt {
        receipt_digest: digest(3),
        capability_digest: digest(4),
        executor_identity_id: "executor-test".to_owned(),
        receipt_id: "receipt-3".to_owned(),
        quantity: 6,
        codes: vec!["KW-8009".to_owned(), "KW-1210".to_owned()],
    };
    let expected = length_prefixed_sha256(&[
        "kw-unaccepted-receipts-v1",
        "1",
        &digest(3),
        &digest(4),
        "executor-test",
        "receipt-3",
        "6",
        "2",
        "KW-1210",
        "KW-8009",
    ]);
    assert_eq!(unaccepted_digest(&[one]), expected);
}

#[test]
fn conflict_codes_and_stable_kind_strings() {
    let expected = [
        (ConflictKind::OverQuantity, "KW-3008", "OVER_QUANTITY"),
        (ConflictKind::OverUse, "KW-3007", "OVER_USE"),
        (
            ConflictKind::DuplicateOperation,
            "KW-3009",
            "DUPLICATE_OPERATION",
        ),
        (
            ConflictKind::DuplicateReceiptDigest,
            "KW-3010",
            "DUPLICATE_RECEIPT_DIGEST",
        ),
        (ConflictKind::TimeAnomaly, "KW-3006", "TIME_ANOMALY"),
        (
            ConflictKind::WitnessShortfall,
            "KW-3005",
            "WITNESS_SHORTFALL",
        ),
        (
            ConflictKind::ResourceMismatch,
            "KW-3012",
            "RESOURCE_MISMATCH",
        ),
        (
            ConflictKind::UnknownCapability,
            "KW-3003",
            "UNKNOWN_CAPABILITY",
        ),
        (ConflictKind::ReceiptIdReuse, "KW-3013", "RECEIPT_ID_REUSE"),
    ];
    for (kind, code, stable_string) in expected {
        assert_eq!(conflict_code(kind), code);
        assert_eq!(kind.as_str(), stable_string);
    }

    // The status strings used in digests are stable too.
    assert_eq!(
        ObservedSetStatus::NoConflictDetected.as_str(),
        "NO_CONFLICT_DETECTED"
    );
    assert_eq!(
        ObservedSetStatus::ConflictsPendingReview.as_str(),
        "CONFLICTS_PENDING_REVIEW"
    );
}

#[test]
fn rich_report_digest_is_deterministic() {
    let (quotas, receipts) = rich_input();
    let first = report_of(&quotas, &receipts, 1_700_000_123);
    let second = report_of(&quotas, &receipts, 1_700_000_123);
    assert_eq!(first, second);
    assert_eq!(first, report_of(&quotas, &receipts, 1_700_000_123));
    assert_eq!(
        first.capabilities.len(),
        3,
        "two known quotas (one empty) plus one unknown group"
    );
    assert_eq!(
        first.conflicts_total, 7,
        "six conflicts on cap-a plus one unknown-capability conflict"
    );
    assert!(is_sha256_prefixed_hex(&first.digest));
    for capability in &first.capabilities {
        assert!(is_sha256_prefixed_hex(&capability.digest));
        for conflict in &capability.conflicts {
            assert!(is_sha256_prefixed_hex(&conflict.conflict_id));
        }
    }
}

/// Two executors can choose the same number for their receipts. Everything is counted by digest.
#[test]
fn receipts_of_two_executors_with_one_id_are_two_receipts() {
    let capability_digest = digest(0x70);
    let mut quota = quota("cap", &capability_digest);
    quota.maximum_quantity = 1;
    let mut other = receipt("same", &digest(2), &capability_digest, "op-shared", 1);
    other.executor_identity_id = "executor-other".to_owned();
    let receipts = [
        receipt("same", &digest(1), &capability_digest, "op-shared", 1),
        other,
    ];
    let report = report_of(&[quota], &receipts, 0);
    for kind in [ConflictKind::DuplicateOperation, ConflictKind::OverQuantity] {
        let conflict = single_conflict(&report, kind);
        assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
        assert_eq!(conflict.observed, 2);
    }
    assert_eq!(report.conflicts_total, 2);

    // Another pair with the same ids is another conflict.
    let mut changed = receipts.clone();
    changed[1].receipt_digest = digest(3);
    let mut quota = super::tests::quota("cap", &capability_digest);
    quota.maximum_quantity = 1;
    let changed = report_of(&[quota], &changed, 0);
    let id = |report| {
        single_conflict(report, ConflictKind::OverQuantity)
            .conflict_id
            .clone()
    };
    assert_ne!(id(&report), id(&changed));
}

fn reused(accepted: (u16, &str), refused: (u16, &str)) -> ReusedReceiptId {
    ReusedReceiptId {
        executor_identity_id: "executor-test".to_owned(),
        receipt_id: "same".to_owned(),
        accepted_digest: digest(accepted.0),
        accepted_capability_digest: accepted.1.to_owned(),
        refused_digest: digest(refused.0),
        refused_capability_digest: refused.1.to_owned(),
        refused_quantity: 50,
    }
}

#[test]
fn a_reused_receipt_id_is_a_conflict_on_every_capability_concerned() {
    let (first, second, unknown) = (digest(0x71), digest(0x72), digest(0x73));
    let quotas = [quota("cap-1", &first), quota("cap-2", &second)];
    let receipts = [receipt("same", &digest(1), &first, "op", 1)];
    let refused = |reused: Vec<ReusedReceiptId>| RefusedReceipts {
        reused,
        unaccepted: vec![],
    };
    let one = reused((1, &first), (2, &first));
    let report = reconcile(&quotas, &receipts, &refused(vec![one.clone()]), 0);
    let conflict = single_conflict(&report, ConflictKind::ReceiptIdReuse);
    assert_eq!(conflict.severity, Severity::Critical);
    assert_eq!(conflict.receipt_digests, [digest(1), digest(2)]);
    assert_eq!((conflict.observed, conflict.limit), (2, 1));
    for named in [digest(1), digest(2), "quantity 50".to_owned()] {
        assert!(conflict.detail.contains(&named), "{}", conflict.detail);
    }
    // The refused receipt is not counted.
    let entry = capability(&report, &first);
    assert_eq!((entry.receipts_observed, entry.total_quantity), (1, 1));
    assert!(capability(&report, &second).conflicts.is_empty());

    let two = reused((1, &first), (3, &second));
    let three = reused((1, &first), (4, &unknown));
    let all = refused(vec![one, two, three]);
    let report = reconcile(&quotas, &receipts, &all, 0);
    assert!(report.is_consistent());
    let mut reversed = all.clone();
    reversed.reused.reverse();
    assert_eq!(report, reconcile(&quotas, &receipts, &reversed, 0));
    assert_eq!(capability(&report, &first).conflicts.len(), 3);
    assert_eq!(capability(&report, &second).conflicts.len(), 1);
    assert_eq!(capability(&report, &second).receipts_observed, 0);
    let entry = capability(&report, &unknown);
    assert_eq!(entry.capability_id, format!("unknown:{unknown}"));
    assert_eq!(entry.receipts_observed, 0);
    let kinds: Vec<_> = entry.conflicts.iter().map(|c| c.kind).collect();
    assert_eq!(kinds, [ConflictKind::ReceiptIdReuse]);
}

#[test]
fn unaccepted_receipts_are_named_by_a_digest_and_change_nothing_else() {
    let capability_digest = digest(0x74);
    let quotas = [quota("cap", &capability_digest)];
    let unaccepted = |n: u16| UnacceptedReceipt {
        receipt_digest: digest(n),
        capability_digest: capability_digest.clone(),
        executor_identity_id: "executor-test".to_owned(),
        receipt_id: format!("receipt-{n}"),
        quantity: 1_000_000,
        codes: vec!["KW-8009".to_owned(), "KW-1210".to_owned()],
    };
    let listed = |unaccepted: Vec<UnacceptedReceipt>| RefusedReceipts {
        reused: vec![],
        unaccepted,
    };
    let refused = listed(vec![unaccepted(2), unaccepted(1)]);
    let without = report_of(&quotas, &[], 5);
    let report = reconcile(&quotas, &[], &refused, 5);
    assert_eq!(report.capabilities, without.capabilities);
    assert_eq!((report.receipts_observed, report.conflicts_total), (0, 0));
    assert_eq!(report.unaccepted_count, 2);
    let list = &refused.unaccepted;
    assert_eq!(report.unaccepted_digest, unaccepted_digest(list));
    assert_ne!(report.unaccepted_digest, without.unaccepted_digest);
    assert_ne!(report.digest, without.digest);
    assert!(report.is_consistent());

    // The same receipts in another order, and their codes too.
    let mut other = vec![unaccepted(1), unaccepted(2)];
    other[0].codes.reverse();
    assert_eq!(report, reconcile(&quotas, &[], &listed(other), 5));
    // Every member counts.
    let edits: [fn(&mut Vec<UnacceptedReceipt>); 7] = [
        |list| list[0].receipt_digest = digest(3),
        |list| list[0].capability_digest = digest(3),
        |list| list[0].executor_identity_id.push('x'),
        |list| list[0].receipt_id.push('x'),
        |list| list[0].quantity += 1,
        |list| list[0].codes.truncate(1),
        |list| list.truncate(1),
    ];
    for (number, edit) in edits.into_iter().enumerate() {
        let mut edited = list.clone();
        edit(&mut edited);
        assert_ne!(
            unaccepted_digest(&edited),
            report.unaccepted_digest,
            "{number}"
        );
    }
}

/// The ids and digests cover what they name, so an edited report shows it.
#[test]
fn an_edited_report_is_not_consistent() {
    let (quotas, receipts) = rich_input();
    let refused = RefusedReceipts {
        reused: vec![reused((0x31, &digest(0x20)), (9, &digest(0x20)))],
        unaccepted: vec![UnacceptedReceipt {
            receipt_digest: digest(8),
            capability_digest: digest(0x20),
            executor_identity_id: "executor-test".to_owned(),
            receipt_id: "receipt-8".to_owned(),
            quantity: 1,
            codes: vec!["KW-8009".to_owned()],
        }],
    };
    let good = reconcile(&quotas, &receipts, &refused, 0);
    assert!(good.is_consistent());
    let edits: [fn(&mut ReconciliationReport); 7] = [
        |r| r.conflicts_total += 1,
        |r| r.digest.push('0'),
        |r| r.capabilities[0].total_quantity += 1,
        |r| r.capabilities[0].conflicts[0].observed += 1,
        |r| r.capabilities[0].conflicts[0].receipt_digests.clear(),
        |r| r.unaccepted_count = 0,
        |r| r.unaccepted_digest.push('0'),
    ];
    for (number, edit) in edits.into_iter().enumerate() {
        let mut edited = good.clone();
        edit(&mut edited);
        assert!(!edited.is_consistent(), "edit {number}");
    }
}
