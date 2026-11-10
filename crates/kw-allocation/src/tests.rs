// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use std::collections::BTreeMap;

fn ledger_with_item(quantity: Quantity) -> AllocationLedger {
    let mut ledger = AllocationLedger::new();
    ledger
        .register_stock("item-1", "FOOD", "RATION", quantity)
        .expect("registration should succeed");
    ledger
}

#[test]
fn new_ledger_is_empty_and_consistent() {
    let ledger = AllocationLedger::new();
    assert!(ledger.items().next().is_none());
    assert!(ledger.reservations().next().is_none());
    assert_eq!(ledger.available("anything"), 0);
    assert!(ledger.stock("anything").is_none());
    assert!(ledger.reservation("anything").is_none());
    ledger.check_invariants().expect("empty ledger is valid");
}

#[test]
fn register_stock_records_item() {
    let mut ledger = AllocationLedger::new();
    ledger
        .register_stock("item-1", "FOOD", "RATION", 10)
        .unwrap();

    let item = ledger.stock("item-1").expect("item should exist");
    assert_eq!(item.item_id, "item-1");
    assert_eq!(item.resource_class, "FOOD");
    assert_eq!(item.unit, "RATION");
    assert_eq!(item.total, 10);
    assert_eq!(item.reserved, 0);
    assert_eq!(item.delivered, 0);
    assert_eq!(ledger.available("item-1"), 10);
    ledger.check_invariants().unwrap();
}

#[test]
fn register_stock_rejects_duplicate_and_rejected_args() {
    let mut ledger = ledger_with_item(10);

    let err = ledger
        .register_stock("item-1", "FOOD", "RATION", 99)
        .unwrap_err();
    assert_eq!(err.code(), "KW-2007");
    assert!(matches!(&err, AllocationError::DuplicateItem { item_id } if item_id == "item-1"));
    // The rejected retry must not change the recorded quantity.
    assert_eq!(ledger.stock("item-1").unwrap().total, 10);

    assert_eq!(
        ledger
            .register_stock("", "FOOD", "RATION", 1)
            .unwrap_err()
            .code(),
        "KW-2006"
    );
    assert_eq!(
        ledger
            .register_stock("item-2", "", "RATION", 1)
            .unwrap_err()
            .code(),
        "KW-2006"
    );
    assert_eq!(
        ledger
            .register_stock("item-2", "FOOD", "", 1)
            .unwrap_err()
            .code(),
        "KW-2006"
    );
    assert_eq!(
        ledger
            .register_stock("item-2", "FOOD", "RATION", 0)
            .unwrap_err()
            .code(),
        "KW-2006"
    );
    assert!(
        ledger.stock("item-2").is_none(),
        "rejected args add nothing"
    );
}

#[test]
fn reserve_commit_flow_preserves_availability_and_invariants() {
    let mut ledger = ledger_with_item(10);

    ledger
        .reserve("res-1", "item-1", 4, "delivery to household A")
        .unwrap();

    let reservation = ledger.reservation("res-1").expect("reservation exists");
    assert_eq!(reservation.quantity, 4);
    assert_eq!(reservation.purpose, "delivery to household A");
    assert_eq!(reservation.status, ReservationStatus::Active);
    assert_eq!(ledger.stock("item-1").unwrap().reserved, 4);
    assert_eq!(ledger.available("item-1"), 6);
    ledger.check_invariants().unwrap();

    // Committing a delivery moves reserved -> delivered; availability is unchanged because the
    // quantity was already excluded while the reservation was Active.
    let before_commit = ledger.available("item-1");
    ledger.commit_delivery("res-1").unwrap();
    assert_eq!(ledger.available("item-1"), before_commit);
    assert_eq!(ledger.available("item-1"), 6);
    assert_eq!(
        ledger.reservation("res-1").unwrap().status,
        ReservationStatus::Delivered
    );
    let item = ledger.stock("item-1").unwrap();
    assert_eq!(item.reserved, 0);
    assert_eq!(item.delivered, 4);
    assert_eq!(
        item.total,
        item.reserved + item.delivered + ledger.available("item-1")
    );
    ledger.check_invariants().unwrap();
}

#[test]
fn release_restores_availability() {
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 4, "purpose").unwrap();
    assert_eq!(ledger.available("item-1"), 6);

    ledger.release("res-1").unwrap();
    assert_eq!(ledger.available("item-1"), 10);
    assert_eq!(
        ledger.reservation("res-1").unwrap().status,
        ReservationStatus::Released
    );
    let item = ledger.stock("item-1").unwrap();
    assert_eq!(item.reserved, 0);
    assert_eq!(item.delivered, 0);
    ledger.check_invariants().unwrap();
}

#[test]
fn reserve_rejects_insufficient_stock_with_measurements() {
    let mut ledger = ledger_with_item(5);
    let err = ledger
        .reserve("res-1", "item-1", 6, "too much")
        .unwrap_err();
    assert_eq!(err.code(), "KW-2002");
    assert_eq!(
        err,
        AllocationError::InsufficientStock {
            available: 5,
            requested: 6
        }
    );
    let message = err.to_string();
    assert!(
        message.contains('5'),
        "message should carry available: {message}"
    );
    assert!(
        message.contains('6'),
        "message should carry requested: {message}"
    );
    assert!(
        ledger.reservation("res-1").is_none(),
        "a rejected reservation is not recorded"
    );
    assert!(ledger.items().count() == 1);
    assert_eq!(ledger.available("item-1"), 5);
}

#[test]
fn reserve_rejects_unknown_item_duplicate_id_and_zero_quantity() {
    let mut ledger = ledger_with_item(5);

    let err = ledger
        .reserve("res-1", "missing-item", 1, "purpose")
        .unwrap_err();
    assert_eq!(err.code(), "KW-2001");
    assert!(matches!(&err, AllocationError::UnknownItem { item_id } if item_id == "missing-item"));

    ledger.reserve("res-1", "item-1", 1, "purpose").unwrap();
    let err = ledger
        .reserve("res-1", "item-1", 1, "duplicate id")
        .unwrap_err();
    assert_eq!(err.code(), "KW-2008");
    assert!(
        matches!(&err, AllocationError::DuplicateReservation { reservation_id } if reservation_id == "res-1")
    );

    assert_eq!(
        ledger
            .reserve("res-2", "item-1", 0, "zero")
            .unwrap_err()
            .code(),
        "KW-2006"
    );
    assert_eq!(
        ledger.reserve("", "item-1", 1, "empty").unwrap_err().code(),
        "KW-2006"
    );
    assert_eq!(
        ledger.reserve("res-2", "", 1, "empty").unwrap_err().code(),
        "KW-2006"
    );
    ledger.check_invariants().unwrap();
}

#[test]
fn terminal_reservations_reject_further_transitions() {
    // commit then commit/release
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 2, "purpose").unwrap();
    ledger.commit_delivery("res-1").unwrap();

    let err = ledger.commit_delivery("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2004");
    assert!(matches!(
        &err,
        AllocationError::InvalidTransition {
            status: ReservationStatus::Delivered,
            ..
        }
    ));
    assert_eq!(
        ledger.commit_delivery("res-1").unwrap_err().code(),
        "KW-2004"
    );
    assert_eq!(ledger.release("res-1").unwrap_err().code(), "KW-2004");
    // No transition happened, so the accounting is unchanged.
    assert_eq!(ledger.stock("item-1").unwrap().delivered, 2);
    assert_eq!(ledger.available("item-1"), 8);
    ledger.check_invariants().unwrap();

    // release then release/commit
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 2, "purpose").unwrap();
    ledger.release("res-1").unwrap();
    assert_eq!(ledger.release("res-1").unwrap_err().code(), "KW-2004");
    let err = ledger.commit_delivery("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2004");
    assert!(matches!(
        &err,
        AllocationError::InvalidTransition {
            status: ReservationStatus::Released,
            ..
        }
    ));
    assert_eq!(ledger.available("item-1"), 10);
    ledger.check_invariants().unwrap();
}

#[test]
fn unknown_reservation_transitions_are_rejected() {
    let mut ledger = ledger_with_item(10);
    assert_eq!(
        ledger.commit_delivery("nope").unwrap_err().code(),
        "KW-2003"
    );
    assert_eq!(ledger.release("nope").unwrap_err().code(), "KW-2003");
    assert_eq!(
        ledger.commit_delivery("").unwrap_err().code(),
        "KW-2006",
        "empty reservation id is an internal guard before lookup"
    );
}

#[test]
fn iterators_are_sorted_by_identifier() {
    let mut ledger = AllocationLedger::new();
    ledger
        .register_stock("z-item", "FOOD", "RATION", 1)
        .unwrap();
    ledger
        .register_stock("a-item", "FOOD", "RATION", 2)
        .unwrap();
    ledger
        .register_stock("m-item", "FOOD", "RATION", 1)
        .unwrap();

    let ids: Vec<&str> = ledger.items().map(|item| item.item_id.as_str()).collect();
    assert_eq!(ids, ["a-item", "m-item", "z-item"]);

    ledger.reserve("z-res", "a-item", 1, "p").unwrap();
    ledger.reserve("a-res", "a-item", 1, "p").unwrap();
    let ids: Vec<&str> = ledger
        .reservations()
        .map(|reservation| reservation.reservation_id.as_str())
        .collect();
    assert_eq!(ids, ["a-res", "z-res"]);
}

#[test]
fn u64_max_quantities_are_accounted_without_wrapping() {
    let mut ledger = AllocationLedger::new();
    ledger
        .register_stock("item-max", "FOOD", "RATION", Quantity::MAX)
        .unwrap();
    assert_eq!(ledger.available("item-max"), Quantity::MAX);

    ledger.reserve("res-max", "item-max", 1, "purpose").unwrap();
    assert_eq!(ledger.available("item-max"), Quantity::MAX - 1);
    let err = ledger
        .reserve("res-over", "item-max", Quantity::MAX, "too much")
        .unwrap_err();
    assert_eq!(
        err,
        AllocationError::InsufficientStock {
            available: Quantity::MAX - 1,
            requested: Quantity::MAX,
        }
    );
    ledger.check_invariants().unwrap();
}

#[test]
fn commit_detects_missing_item_underflow_and_overflow() {
    // Reservation refers to an item that is no longer present (corrupt ledger).
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    ledger.items.remove("item-1");
    let err = ledger.commit_delivery("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2006");
    assert!(matches!(&err, AllocationError::InvariantViolation { .. }));

    // reserved counter is smaller than the reservation quantity (corrupt ledger).
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    ledger.items.get_mut("item-1").unwrap().reserved = 0;
    let err = ledger.commit_delivery("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2006");
    assert!(matches!(&err, AllocationError::InvariantViolation { .. }));
    // The failed transition must not half-apply.
    assert_eq!(
        ledger.reservation("res-1").unwrap().status,
        ReservationStatus::Active
    );

    // delivered addition would overflow (corrupt ledger; unreachable through public API).
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    {
        let item = ledger.items.get_mut("item-1").unwrap();
        item.total = Quantity::MAX;
        item.reserved = 3;
        item.delivered = Quantity::MAX - 2;
    }
    let err = ledger.commit_delivery("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2005");
    assert_eq!(err, AllocationError::QuantityOverflow);
    assert_eq!(
        ledger.reservation("res-1").unwrap().status,
        ReservationStatus::Active,
        "overflowing commit must not half-apply"
    );
}

#[test]
fn release_detects_missing_item_and_underflow() {
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    ledger.items.remove("item-1");
    let err = ledger.release("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2006");
    assert!(matches!(&err, AllocationError::InvariantViolation { .. }));

    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    ledger.items.get_mut("item-1").unwrap().reserved = 2;
    let err = ledger.release("res-1").unwrap_err();
    assert_eq!(err.code(), "KW-2006");
    assert!(matches!(&err, AllocationError::InvariantViolation { .. }));
}

#[test]
fn check_invariants_rejects_corrupt_counters() {
    // reserved counter does not match the sum of Active reservations.
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 3, "purpose").unwrap();
    ledger.items.get_mut("item-1").unwrap().reserved = 4;
    let err = ledger.check_invariants().unwrap_err();
    assert_eq!(err.code(), "KW-2006");
    assert!(matches!(&err, AllocationError::InvariantViolation { .. }));

    // reserved + delivered exceeds total.
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 4, "purpose").unwrap();
    ledger.items.get_mut("item-1").unwrap().total = 3;
    let err = ledger.check_invariants().unwrap_err();
    assert_eq!(err.code(), "KW-2006");

    // reservation refers to an unregistered item.
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 4, "purpose").unwrap();
    ledger.items.remove("item-1");
    let err = ledger.check_invariants().unwrap_err();
    assert_eq!(err.code(), "KW-2006");

    // zero total is structurally invalid.
    let mut ledger = ledger_with_item(10);
    ledger.items.get_mut("item-1").unwrap().total = 0;
    assert!(matches!(
        ledger.check_invariants().unwrap_err(),
        AllocationError::InvariantViolation { .. }
    ));

    // valid ledgers still pass after mixed histories.
    let mut ledger = ledger_with_item(10);
    ledger.reserve("res-1", "item-1", 2, "purpose").unwrap();
    ledger.reserve("res-2", "item-1", 3, "purpose").unwrap();
    ledger.commit_delivery("res-2").unwrap();
    ledger.release("res-1").unwrap();
    ledger.check_invariants().unwrap();
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(
        AllocationError::InvalidArgument {
            detail: String::new()
        }
        .code(),
        "KW-2006"
    );
    assert_eq!(
        AllocationError::DuplicateItem {
            item_id: String::new()
        }
        .code(),
        "KW-2007"
    );
    assert_eq!(
        AllocationError::DuplicateReservation {
            reservation_id: String::new()
        }
        .code(),
        "KW-2008"
    );
    assert_eq!(
        AllocationError::UnknownItem {
            item_id: String::new()
        }
        .code(),
        "KW-2001"
    );
    assert_eq!(
        AllocationError::InsufficientStock {
            available: 0,
            requested: 1
        }
        .code(),
        "KW-2002"
    );
    assert_eq!(
        AllocationError::UnknownReservation {
            reservation_id: String::new()
        }
        .code(),
        "KW-2003"
    );
    assert_eq!(
        AllocationError::InvalidTransition {
            reservation_id: String::new(),
            status: ReservationStatus::Delivered
        }
        .code(),
        "KW-2004"
    );
    assert_eq!(AllocationError::QuantityOverflow.code(), "KW-2005");
    assert_eq!(
        AllocationError::InvariantViolation {
            detail: String::new()
        }
        .code(),
        "KW-2006"
    );
}

type ShadowReservation = (String, Quantity, ReservationStatus);

/// Deterministic pseudo-random generator; the crate has no `rand` dependency and the test must
/// be reproducible across machines and runs.
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

fn shadow_available(item: &(Quantity, Quantity, Quantity)) -> Quantity {
    item.0 - item.1 - item.2
}

/// Runs a long deterministic mix of valid and invalid operations, checking the full accounting
/// invariant and a shadow model after every single step.
#[test]
fn deterministic_operation_sequence_preserves_invariants() {
    let mut rng = Lcg::new(0x5eed_1234_abcd_9876);
    let mut ledger = AllocationLedger::new();
    let mut shadow_items: BTreeMap<String, (Quantity, Quantity, Quantity)> = BTreeMap::new();
    let mut shadow_reservations: BTreeMap<String, ShadowReservation> = BTreeMap::new();
    let mut item_counter = 0u64;
    let mut reservation_counter = 0u64;

    for step in 0..800u32 {
        match rng.below(10) {
            // Register a fresh item.
            0..=2 => {
                item_counter += 1;
                let item_id = format!("item-{item_counter:03}");
                let quantity = 1 + rng.below(100);
                ledger
                    .register_stock(&item_id, "FOOD", "RATION", quantity)
                    .unwrap_or_else(|err| panic!("step {step}: register failed: {err}"));
                shadow_items.insert(item_id, (quantity, 0, 0));
            }
            // Reserve a quantity that fits.
            3..=5 => {
                let candidates: Vec<(String, Quantity)> = shadow_items
                    .iter()
                    .map(|(item_id, item)| (item_id.clone(), shadow_available(item)))
                    .filter(|(_, available)| *available > 0)
                    .collect();
                if candidates.is_empty() {
                    continue;
                }
                let (item_id, available) =
                    candidates[rng.below(candidates.len() as u64) as usize].clone();
                let quantity = 1 + rng.below(available);
                reservation_counter += 1;
                let reservation_id = format!("res-{reservation_counter:03}");
                ledger
                    .reserve(&reservation_id, &item_id, quantity, "test purpose")
                    .unwrap_or_else(|err| panic!("step {step}: reserve failed: {err}"));
                shadow_items.get_mut(&item_id).unwrap().1 += quantity;
                shadow_reservations.insert(
                    reservation_id,
                    (item_id, quantity, ReservationStatus::Active),
                );
            }
            // Over-reservation must be rejected and leave no trace.
            6 => {
                let candidates: Vec<(String, Quantity)> = shadow_items
                    .iter()
                    .map(|(item_id, item)| (item_id.clone(), shadow_available(item)))
                    .filter(|(_, available)| *available < Quantity::MAX)
                    .collect();
                if candidates.is_empty() {
                    continue;
                }
                let (item_id, available) =
                    candidates[rng.below(candidates.len() as u64) as usize].clone();
                reservation_counter += 1;
                let reservation_id = format!("res-{reservation_counter:03}");
                let err = ledger
                    .reserve(&reservation_id, &item_id, available + 1, "too much")
                    .unwrap_err();
                assert_eq!(err.code(), "KW-2002", "step {step}");
                assert!(matches!(&err, AllocationError::InsufficientStock { .. }));
                assert!(ledger.reservation(&reservation_id).is_none());
            }
            // Commit a random active reservation.
            7 => {
                let active: Vec<String> = shadow_reservations
                    .iter()
                    .filter(|(_, (_, _, status))| *status == ReservationStatus::Active)
                    .map(|(reservation_id, _)| reservation_id.clone())
                    .collect();
                if active.is_empty() {
                    continue;
                }
                let reservation_id = active[rng.below(active.len() as u64) as usize].clone();
                ledger
                    .commit_delivery(&reservation_id)
                    .unwrap_or_else(|err| panic!("step {step}: commit failed: {err}"));
                let entry = shadow_reservations.get_mut(&reservation_id).unwrap();
                let (item_id, quantity) = (entry.0.clone(), entry.1);
                entry.2 = ReservationStatus::Delivered;
                let item = shadow_items.get_mut(&item_id).unwrap();
                item.1 -= quantity;
                item.2 += quantity;
            }
            // Release a random active reservation.
            8 => {
                let active: Vec<String> = shadow_reservations
                    .iter()
                    .filter(|(_, (_, _, status))| *status == ReservationStatus::Active)
                    .map(|(reservation_id, _)| reservation_id.clone())
                    .collect();
                if active.is_empty() {
                    continue;
                }
                let reservation_id = active[rng.below(active.len() as u64) as usize].clone();
                ledger
                    .release(&reservation_id)
                    .unwrap_or_else(|err| panic!("step {step}: release failed: {err}"));
                let entry = shadow_reservations.get_mut(&reservation_id).unwrap();
                let (item_id, quantity) = (entry.0.clone(), entry.1);
                entry.2 = ReservationStatus::Released;
                shadow_items.get_mut(&item_id).unwrap().1 -= quantity;
            }
            // Invalid operations must be rejected without mutating the ledger.
            _ => match rng.below(5) {
                0 => {
                    if let Some((item_id, item)) = shadow_items.iter().next() {
                        let err = ledger
                            .register_stock(item_id, "FOOD", "RATION", item.0)
                            .unwrap_err();
                        assert_eq!(err.code(), "KW-2007", "step {step}");
                    }
                }
                1 => {
                    let err = ledger
                        .reserve("res-ghost", "ghost-item", 1, "purpose")
                        .unwrap_err();
                    assert_eq!(err.code(), "KW-2001", "step {step}");
                    assert!(ledger.reservation("res-ghost").is_none());
                }
                2 => {
                    if let Some(item_id) = shadow_items.keys().next() {
                        let err = ledger.reserve("res-zero", item_id, 0, "zero").unwrap_err();
                        assert_eq!(err.code(), "KW-2006", "step {step}");
                        assert!(ledger.reservation("res-zero").is_none());
                    }
                }
                3 => {
                    let err = ledger.commit_delivery("res-ghost").unwrap_err();
                    assert_eq!(err.code(), "KW-2003", "step {step}");
                }
                _ => {
                    let terminal: Vec<String> = shadow_reservations
                        .iter()
                        .filter(|(_, (_, _, status))| *status != ReservationStatus::Active)
                        .map(|(reservation_id, _)| reservation_id.clone())
                        .collect();
                    if let Some(reservation_id) = terminal.first() {
                        let original = shadow_reservations.get(reservation_id).unwrap().clone();
                        let err = ledger.commit_delivery(reservation_id).unwrap_err();
                        assert_eq!(err.code(), "KW-2004", "step {step}");
                        // The rejected transition must not change any bookkeeping.
                        assert_eq!(shadow_reservations.get(reservation_id).unwrap(), &original);
                    }
                }
            },
        }

        // Full invariant check after every operation, valid or rejected.
        ledger
            .check_invariants()
            .unwrap_or_else(|err| panic!("step {step}: invariant check failed: {err}"));

        // Conservation: total == available + reserved + delivered and shadow agreement.
        assert_eq!(
            ledger.items().count(),
            shadow_items.len(),
            "step {step}: item count"
        );
        assert_eq!(
            ledger.reservations().count(),
            shadow_reservations.len(),
            "step {step}: reservation count"
        );
        for (item_id, (total, reserved, delivered)) in &shadow_items {
            let item = ledger
                .stock(item_id)
                .unwrap_or_else(|| panic!("step {step}: missing item {item_id}"));
            assert_eq!(item.total, *total, "step {step}: {item_id} total");
            assert_eq!(item.reserved, *reserved, "step {step}: {item_id} reserved");
            assert_eq!(
                item.delivered, *delivered,
                "step {step}: {item_id} delivered"
            );
            let exact_available = total - reserved - delivered;
            assert_eq!(
                ledger.available(item_id),
                exact_available,
                "step {step}: {item_id} available"
            );
            assert_eq!(
                item.total,
                ledger.available(item_id) + item.reserved + item.delivered,
                "step {step}: {item_id} conservation"
            );
        }
        for (reservation_id, (item_id, quantity, status)) in &shadow_reservations {
            let reservation = ledger
                .reservation(reservation_id)
                .unwrap_or_else(|| panic!("step {step}: missing reservation {reservation_id}"));
            assert_eq!(reservation.item_id, *item_id, "step {step}");
            assert_eq!(reservation.quantity, *quantity, "step {step}");
            assert_eq!(reservation.status, *status, "step {step}");
        }
    }

    // The sequence must actually have exercised the ledger, not just skipped steps.
    assert!(
        shadow_items.len() > 20,
        "test sequence registered too few items"
    );
    assert!(
        shadow_reservations
            .values()
            .any(|(_, _, status)| *status == ReservationStatus::Delivered),
        "test sequence never committed a delivery"
    );
    assert!(
        shadow_reservations
            .values()
            .any(|(_, _, status)| *status == ReservationStatus::Released),
        "test sequence never released a reservation"
    );
}
