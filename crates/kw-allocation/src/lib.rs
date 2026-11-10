// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! # KW-Allocation — physical stock accounting for the Koinoweave offline protocol
//!
//! This crate owns one invariant: a committed reservation cannot be promised to a second
//! recipient on this device. Physical stock accounting is the foundation of Koinoweave; it
//! works with zero connectivity and zero counterparty, and it does not depend on e-cash,
//! signatures, clocks, or a network.
//!
//! The ledger is a pure in-memory value. It is intentionally isolated from storage, crypto and
//! the kernel: the caller (the kernel composition root) persists snapshots and ledger events,
//! validates that identifiers refer to registered entities, and owns replay digests.
//!
//! ## Accounting model
//!
//! Every stock item tracks three quantities:
//!
//! ```text
//! total = available + reserved + delivered
//! ```
//!
//! * `total` is the on-hand quantity recorded by the operator. The operator's physical count
//!   is an input and is *not* something this crate can verify.
//! * `reserved` is the sum of quantities of `Active` reservations.
//! * `delivered` is the sum of quantities of `Delivered` reservations.
//! * `available` is derived as `total - reserved - delivered`.
//!
//! A reservation is a monotonic state machine:
//!
//! ```text
//!             reserve                commit_delivery
//!   (new) --------------> Active --------------------> Delivered
//!                          |
//!                          | release
//!                          v
//!                       Released
//! ```
//!
//! `Active` is the only state that can transition, and transitions are not reversible. A
//! second `commit_delivery` or `release` on the same reservation is rejected with
//! [`AllocationError::InvalidTransition`] (code `KW-2004`); it is never silently applied twice.
//!
//! ## Determinism
//!
//! Items and reservations are stored in [`std::collections::BTreeMap`]s and every iterator is
//! ordered by identifier. No `HashMap` iteration order can leak into caller-visible output or
//! into a caller-computed digest. Operations are pure functions of the ledger state and their
//! arguments.
//!
//! ## What this crate deliberately does not do
//!
//! * **No state digest.** Replay/state digests belong to the kernel, which also owns the
//!   canonical encoding profile. This crate has no hashing dependency; keeping it pure makes
//!   the accounting kernel independently testable.
//! * **No final settlement.** Stock accounting is local bookkeeping. Two disconnected devices
//!   can each reserve the same physical item; that cross-partition double allocation is an
//!   unavoidable offline condition and is surfaced by reconciliation, not "fixed" here.
//! * **No user-facing input validation.** The kernel validates identifier formats and registry
//!   membership before calling this crate. Empty identifiers and zero quantities are rejected
//!   here only as internal invariant guards, and they map to `KW-2006`
//!   (`ALLOCATION_INVARIANT_VIOLATION`). Callers should validate first and present their own
//!   error surface; these guards exist so a malformed call cannot corrupt accounting.
//!
//! ## Error codes
//!
//! [`AllocationError::code`] returns a stable protocol code from
//! `docs/protocols/error-codes.md`:
//!
//! | Variant | Code | Meaning |
//! | --- | --- | --- |
//! | [`AllocationError::InvalidArgument`] | `KW-2006` | Internal guard: empty identifier or zero quantity (kernel validates input first) |
//! | [`AllocationError::UnknownItem`] | `KW-2001` | No stock item with that id |
//! | [`AllocationError::InsufficientStock`] | `KW-2002` | Requested quantity exceeds available stock |
//! | [`AllocationError::UnknownReservation`] | `KW-2003` | No reservation with that id |
//! | [`AllocationError::InvalidTransition`] | `KW-2004` | Reservation is already delivered or released |
//! | [`AllocationError::QuantityOverflow`] | `KW-2005` | Quantity arithmetic would overflow |
//! | [`AllocationError::InvariantViolation`] | `KW-2006` | Accounting invariant broken (including internal guard failures) |
//! | [`AllocationError::DuplicateItem`] | `KW-2007` | Stock item already registered |
//! | [`AllocationError::DuplicateReservation`] | `KW-2008` | Reservation id already used |
//!
//! # Example
//!
//! ```
//! use kw_allocation::{AllocationLedger, AllocationError};
//!
//! let mut ledger = AllocationLedger::new();
//! ledger.register_stock("item-1", "FOOD", "RATION", 10).unwrap();
//! assert_eq!(ledger.available("item-1"), 10);
//!
//! ledger.reserve("res-1", "item-1", 4, "delivery to household A").unwrap();
//! assert_eq!(ledger.available("item-1"), 6);
//!
//! ledger.commit_delivery("res-1").unwrap();
//! // Committing does not change availability: the stock left the shelf, it was
//! // already excluded while the reservation was active.
//! assert_eq!(ledger.available("item-1"), 6);
//!
//! let err = ledger.reserve("res-2", "item-1", 7, "second delivery").unwrap_err();
//! assert_eq!(err.code(), "KW-2002");
//! ```

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

/// A quantity of a physical resource, in the item's registered unit.
///
/// Quantities are integers. Arithmetic is checked: operations that would overflow or
/// underflow report [`AllocationError::QuantityOverflow`] or
/// [`AllocationError::InvariantViolation`] instead of wrapping. All quantities must be greater
/// than zero; a zero-quantity reservation or stock item is rejected as an internal guard.
pub type Quantity = u64;

/// A registered physical stock item and its accounting counters.
///
/// The counters are maintained by [`AllocationLedger`]; callers should treat them as read-only
/// observations. The item-level invariant is
/// `reserved + delivered <= total`, with `available == total - reserved - delivered`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StockItem {
    /// Opaque identifier supplied by the caller (kernel-validated).
    pub item_id: String,
    /// Resource class, e.g. a registered class such as `FOOD` (opaque to this crate).
    pub resource_class: String,
    /// Unit the quantities are counted in, e.g. `RATION` (opaque to this crate).
    pub unit: String,
    /// Total on-hand quantity recorded by the operator.
    pub total: Quantity,
    /// Quantity currently held by `Active` reservations.
    pub reserved: Quantity,
    /// Quantity already committed as delivered.
    pub delivered: Quantity,
}

/// Lifecycle state of a [`Reservation`].
///
/// Transitions are monotonic: `Active -> Delivered` or `Active -> Released`. There is no path
/// back to `Active`, and a terminal reservation can never transition again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReservationStatus {
    /// The quantity is held for a purpose and cannot be promised again.
    Active,
    /// The quantity was delivered; it moved from `reserved` to `delivered`.
    Delivered,
    /// The quantity was returned to availability.
    Released,
}

/// A claim on part of a stock item's quantity.
///
/// A reservation is the kernel's record that a quantity was promised for a purpose (for
/// example, a capability id). The purpose is free text supplied by the caller; this crate does
/// not interpret it. The reservation's quantity is excluded from `available` while it is
/// `Active`, is counted as delivered after [`AllocationLedger::commit_delivery`], and is
/// returned to availability after [`AllocationLedger::release`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reservation {
    /// Opaque identifier supplied by the caller (kernel-validated).
    pub reservation_id: String,
    /// Identifier of the [`StockItem`] this reservation holds quantity from.
    pub item_id: String,
    /// Quantity held; always greater than zero.
    pub quantity: Quantity,
    /// Free-text purpose (for example a capability id). Not interpreted by this crate.
    pub purpose: String,
    /// Current lifecycle state.
    pub status: ReservationStatus,
}

/// In-memory stock and reservation accounting ledger.
///
/// This is a deterministic value type: all operations are pure functions of the current state
/// and their arguments, and every iterator produced by this type is sorted by identifier.
/// Cloning a ledger produces an independent copy.
///
/// The ledger does not duplicate the caller's identity registry. Identifiers are opaque strings;
/// the kernel is responsible for validating them before insertion. See the crate docs for the
/// accounting model and invariants.
#[derive(Clone, Debug, Default)]
pub struct AllocationLedger {
    items: BTreeMap<String, StockItem>,
    reservations: BTreeMap<String, Reservation>,
}

/// Errors produced by [`AllocationLedger`] operations.
///
/// Every variant maps to a stable protocol code via [`AllocationError::code`]; codes come from
/// the closed registry in `docs/protocols/error-codes.md` and are never renumbered or reused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AllocationError {
    /// A rejected argument that the kernel should have validated first.
    ///
    /// This is an internal invariant guard for empty identifiers or a zero quantity. The
    /// kernel validates input format and registry membership before calling this crate, so a
    /// caller that receives this variant has skipped validation. Code `KW-2006`.
    #[error(
        "invalid allocation argument (internal guard; the kernel validates input first): {detail}"
    )]
    InvalidArgument {
        /// Human-readable detail describing which argument was rejected.
        detail: String,
    },
    /// A stock item with this id is already registered. Code `KW-2007`.
    #[error("stock item {item_id:?} is already registered")]
    DuplicateItem {
        /// The duplicated item id.
        item_id: String,
    },
    /// A reservation with this id is already registered. Code `KW-2008`.
    #[error("reservation {reservation_id:?} is already registered")]
    DuplicateReservation {
        /// The duplicated reservation id.
        reservation_id: String,
    },
    /// No stock item with this id is registered. Code `KW-2001`.
    #[error("stock item {item_id:?} is not registered")]
    UnknownItem {
        /// The unknown item id.
        item_id: String,
    },
    /// The requested quantity exceeds currently available stock. Code `KW-2002`.
    ///
    /// `available` is the measured value at the time of the rejected call and `requested` is
    /// the quantity that was asked for.
    #[error("insufficient available stock: {available} available, {requested} requested")]
    InsufficientStock {
        /// Available quantity at the time of the rejected call.
        available: Quantity,
        /// Quantity the caller requested.
        requested: Quantity,
    },
    /// No reservation with this id is registered. Code `KW-2003`.
    #[error("reservation {reservation_id:?} is not registered")]
    UnknownReservation {
        /// The unknown reservation id.
        reservation_id: String,
    },
    /// The reservation is not `Active` and cannot transition again. Code `KW-2004`.
    ///
    /// Reservations are monotonic; a delivered or released reservation can never be committed
    /// or released a second time.
    #[error("reservation {reservation_id:?} is not Active (current status: {status:?})")]
    InvalidTransition {
        /// The reservation whose transition was rejected.
        reservation_id: String,
        /// The reservation's current (terminal) status.
        status: ReservationStatus,
    },
    /// Quantity arithmetic would overflow. Code `KW-2005`.
    ///
    /// Reaching this variant indicates corrupt state or a caller bypassing the public API; all
    /// public operations are checked and cannot overflow a valid ledger.
    #[error("quantity arithmetic would overflow")]
    QuantityOverflow,
    /// An accounting invariant is broken. Code `KW-2006`.
    ///
    /// This includes inconsistent bookkeeping detected by
    /// [`AllocationLedger::check_invariants`] and internal guard failures.
    #[error("allocation invariant violated: {detail}")]
    InvariantViolation {
        /// Human-readable detail describing the violated invariant.
        detail: String,
    },
}

impl AllocationError {
    /// Returns the stable protocol error code for this error.
    ///
    /// Codes are part of the protocol surface and must not change. See the crate-level error
    /// table for the mapping.
    pub fn code(&self) -> &'static str {
        match self {
            AllocationError::InvalidArgument { .. }
            | AllocationError::InvariantViolation { .. } => "KW-2006",
            AllocationError::DuplicateItem { .. } => "KW-2007",
            AllocationError::DuplicateReservation { .. } => "KW-2008",
            AllocationError::UnknownItem { .. } => "KW-2001",
            AllocationError::InsufficientStock { .. } => "KW-2002",
            AllocationError::UnknownReservation { .. } => "KW-2003",
            AllocationError::InvalidTransition { .. } => "KW-2004",
            AllocationError::QuantityOverflow => "KW-2005",
        }
    }
}

impl AllocationLedger {
    /// Creates an empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new stock item with `quantity` on hand.
    ///
    /// The item starts with no reservations and no deliveries. Item ids are unique; registering
    /// an id twice is rejected rather than adding stock, so a retried registration can never
    /// silently double the count.
    ///
    /// # Errors
    ///
    /// * [`AllocationError::InvalidArgument`] if an id, class or unit is empty, or `quantity`
    ///   is zero (internal guard: the kernel validates input first).
    /// * [`AllocationError::DuplicateItem`] if `item_id` is already registered.
    pub fn register_stock(
        &mut self,
        item_id: &str,
        resource_class: &str,
        unit: &str,
        quantity: Quantity,
    ) -> Result<(), AllocationError> {
        ensure_non_empty(item_id, "stock item id")?;
        ensure_non_empty(resource_class, "resource class")?;
        ensure_non_empty(unit, "unit")?;
        if quantity == 0 {
            return Err(invalid_argument("stock quantity must be greater than zero"));
        }

        match self.items.entry(item_id.to_owned()) {
            Entry::Occupied(_) => Err(AllocationError::DuplicateItem {
                item_id: item_id.to_owned(),
            }),
            Entry::Vacant(slot) => {
                slot.insert(StockItem {
                    item_id: item_id.to_owned(),
                    resource_class: resource_class.to_owned(),
                    unit: unit.to_owned(),
                    total: quantity,
                    reserved: 0,
                    delivered: 0,
                });
                Ok(())
            }
        }
    }

    /// Returns the stock item registered under `item_id`, if any.
    pub fn stock(&self, item_id: &str) -> Option<&StockItem> {
        self.items.get(item_id)
    }

    /// Returns the currently available quantity of `item_id`: `total - reserved - delivered`.
    ///
    /// Returns `0` for an unknown item id. The subtraction is saturating, so a ledger whose
    /// counters were corrupted externally reports zero rather than panicking or wrapping;
    /// [`AllocationLedger::check_invariants`] is the authoritative validity check.
    pub fn available(&self, item_id: &str) -> Quantity {
        self.items.get(item_id).map_or(0, available_of)
    }

    /// Reserves `quantity` of `item_id` under a new reservation id.
    ///
    /// The reservation starts [`ReservationStatus::Active`] and immediately reduces available
    /// stock, so the same unit cannot be promised to a second recipient by this ledger. The
    /// purpose is free text (for example a capability id) and is stored verbatim.
    ///
    /// # Errors
    ///
    /// * [`AllocationError::InvalidArgument`] for empty ids or a zero quantity (internal guard:
    ///   the kernel validates input first).
    /// * [`AllocationError::DuplicateReservation`] if `reservation_id` is already used.
    /// * [`AllocationError::UnknownItem`] if `item_id` is not registered.
    /// * [`AllocationError::InsufficientStock`] if `quantity` exceeds available stock.
    /// * [`AllocationError::QuantityOverflow`] if the arithmetic would overflow a corrupted
    ///   ledger (unreachable through the public API on a valid ledger).
    pub fn reserve(
        &mut self,
        reservation_id: &str,
        item_id: &str,
        quantity: Quantity,
        purpose: &str,
    ) -> Result<(), AllocationError> {
        ensure_non_empty(reservation_id, "reservation id")?;
        ensure_non_empty(item_id, "stock item id")?;
        if quantity == 0 {
            return Err(invalid_argument(
                "reservation quantity must be greater than zero",
            ));
        }

        match self.reservations.entry(reservation_id.to_owned()) {
            Entry::Occupied(_) => Err(AllocationError::DuplicateReservation {
                reservation_id: reservation_id.to_owned(),
            }),
            Entry::Vacant(slot) => {
                let available = match self.items.get(item_id) {
                    Some(item) => available_of(item),
                    None => {
                        return Err(AllocationError::UnknownItem {
                            item_id: item_id.to_owned(),
                        });
                    }
                };
                if quantity > available {
                    return Err(AllocationError::InsufficientStock {
                        available,
                        requested: quantity,
                    });
                }

                let item = self.items.get_mut(item_id).ok_or_else(|| {
                    invariant_violation(format!(
                        "stock item {item_id:?} disappeared while reserving"
                    ))
                })?;
                item.reserved = item
                    .reserved
                    .checked_add(quantity)
                    .ok_or(AllocationError::QuantityOverflow)?;
                slot.insert(Reservation {
                    reservation_id: reservation_id.to_owned(),
                    item_id: item_id.to_owned(),
                    quantity,
                    purpose: purpose.to_owned(),
                    status: ReservationStatus::Active,
                });
                Ok(())
            }
        }
    }

    /// Commits an `Active` reservation as delivered.
    ///
    /// The reserved quantity is moved to delivered: `reserved -= quantity`,
    /// `delivered += quantity`. Available stock is unchanged, because the quantity was already
    /// excluded from availability while the reservation was active.
    ///
    /// # Errors
    ///
    /// * [`AllocationError::UnknownReservation`] if no such reservation exists.
    /// * [`AllocationError::InvalidTransition`] if the reservation is not `Active`.
    /// * [`AllocationError::InvariantViolation`] if the reservation refers to a missing item or
    ///   the item counters cannot absorb the transition (corrupt ledger).
    /// * [`AllocationError::QuantityOverflow`] on arithmetic overflow (corrupt ledger).
    pub fn commit_delivery(&mut self, reservation_id: &str) -> Result<(), AllocationError> {
        ensure_non_empty(reservation_id, "reservation id")?;

        let (item_id, quantity) = match self.reservations.get(reservation_id) {
            None => {
                return Err(AllocationError::UnknownReservation {
                    reservation_id: reservation_id.to_owned(),
                });
            }
            Some(reservation) => {
                if reservation.status != ReservationStatus::Active {
                    return Err(AllocationError::InvalidTransition {
                        reservation_id: reservation_id.to_owned(),
                        status: reservation.status,
                    });
                }
                (reservation.item_id.clone(), reservation.quantity)
            }
        };

        let item = self.items.get_mut(&item_id).ok_or_else(|| {
            invariant_violation(format!(
                "reservation {reservation_id:?} refers to unregistered item {item_id:?}"
            ))
        })?;
        let reserved = item.reserved.checked_sub(quantity).ok_or_else(|| {
            invariant_violation(format!(
                "reservation {reservation_id:?} holds more quantity than item {item_id:?} has reserved"
            ))
        })?;
        let delivered = item
            .delivered
            .checked_add(quantity)
            .ok_or(AllocationError::QuantityOverflow)?;
        item.reserved = reserved;
        item.delivered = delivered;

        match self.reservations.get_mut(reservation_id) {
            Some(reservation) => {
                reservation.status = ReservationStatus::Delivered;
                Ok(())
            }
            None => Err(invariant_violation(format!(
                "reservation {reservation_id:?} disappeared while committing delivery"
            ))),
        }
    }

    /// Releases an `Active` reservation, returning its quantity to availability.
    ///
    /// # Errors
    ///
    /// * [`AllocationError::UnknownReservation`] if no such reservation exists.
    /// * [`AllocationError::InvalidTransition`] if the reservation is not `Active`.
    /// * [`AllocationError::InvariantViolation`] if the reservation refers to a missing item or
    ///   the item counters cannot absorb the release (corrupt ledger).
    pub fn release(&mut self, reservation_id: &str) -> Result<(), AllocationError> {
        ensure_non_empty(reservation_id, "reservation id")?;

        let (item_id, quantity) = match self.reservations.get(reservation_id) {
            None => {
                return Err(AllocationError::UnknownReservation {
                    reservation_id: reservation_id.to_owned(),
                });
            }
            Some(reservation) => {
                if reservation.status != ReservationStatus::Active {
                    return Err(AllocationError::InvalidTransition {
                        reservation_id: reservation_id.to_owned(),
                        status: reservation.status,
                    });
                }
                (reservation.item_id.clone(), reservation.quantity)
            }
        };

        let item = self.items.get_mut(&item_id).ok_or_else(|| {
            invariant_violation(format!(
                "reservation {reservation_id:?} refers to unregistered item {item_id:?}"
            ))
        })?;
        item.reserved = item.reserved.checked_sub(quantity).ok_or_else(|| {
            invariant_violation(format!(
                "reservation {reservation_id:?} holds more quantity than item {item_id:?} has reserved"
            ))
        })?;

        match self.reservations.get_mut(reservation_id) {
            Some(reservation) => {
                reservation.status = ReservationStatus::Released;
                Ok(())
            }
            None => Err(invariant_violation(format!(
                "reservation {reservation_id:?} disappeared while releasing"
            ))),
        }
    }

    /// Returns the reservation registered under `reservation_id`, if any.
    pub fn reservation(&self, reservation_id: &str) -> Option<&Reservation> {
        self.reservations.get(reservation_id)
    }

    /// Iterates over every stock item in ascending item-id order.
    pub fn items(&self) -> impl Iterator<Item = &StockItem> + '_ {
        self.items.values()
    }

    /// Iterates over every reservation in ascending reservation-id order.
    pub fn reservations(&self) -> impl Iterator<Item = &Reservation> + '_ {
        self.reservations.values()
    }

    /// Checks the complete accounting invariant of the ledger.
    ///
    /// This is the authoritative consistency check. It verifies, deterministically and in
    /// identifier order:
    ///
    /// * every item field is structurally valid and its key matches `item_id`;
    /// * every reservation is structurally valid, has a positive quantity, and refers to a
    ///   registered item;
    /// * per item, `reserved` equals the sum of `Active` reservation quantities and `delivered`
    ///   equals the sum of `Delivered` reservation quantities (the per-status bookkeeping rule);
    /// * per item, `reserved + delivered <= total` and
    ///   `available == total - reserved - delivered` with no saturating drift.
    ///
    /// Returns [`AllocationError::InvariantViolation`] (code `KW-2006`) with a descriptive
    /// detail on the first violation found.
    pub fn check_invariants(&self) -> Result<(), AllocationError> {
        let mut active_sums: BTreeMap<&str, Quantity> = BTreeMap::new();
        let mut delivered_sums: BTreeMap<&str, Quantity> = BTreeMap::new();

        for (reservation_id, reservation) in &self.reservations {
            if reservation.reservation_id.is_empty() {
                return Err(invariant_violation(format!(
                    "reservation key {reservation_id:?} has an empty reservation_id"
                )));
            }
            if reservation.reservation_id != *reservation_id {
                return Err(invariant_violation(format!(
                    "reservation key {reservation_id:?} does not match its reservation_id {:?}",
                    reservation.reservation_id
                )));
            }
            if reservation.item_id.is_empty() {
                return Err(invariant_violation(format!(
                    "reservation {reservation_id:?} has an empty item_id"
                )));
            }
            if reservation.quantity == 0 {
                return Err(invariant_violation(format!(
                    "reservation {reservation_id:?} has zero quantity"
                )));
            }
            if !self.items.contains_key(&reservation.item_id) {
                return Err(invariant_violation(format!(
                    "reservation {reservation_id:?} refers to unregistered item {:?}",
                    reservation.item_id
                )));
            }

            let sums = match reservation.status {
                ReservationStatus::Active => &mut active_sums,
                ReservationStatus::Delivered => &mut delivered_sums,
                ReservationStatus::Released => continue,
            };
            let sum = sums.entry(reservation.item_id.as_str()).or_insert(0);
            *sum = sum.checked_add(reservation.quantity).ok_or_else(|| {
                invariant_violation(format!(
                    "reservation quantity sum for item {:?} overflows",
                    reservation.item_id
                ))
            })?;
        }

        for (item_id, item) in &self.items {
            if item.item_id != *item_id {
                return Err(invariant_violation(format!(
                    "stock item key {item_id:?} does not match its item_id {:?}",
                    item.item_id
                )));
            }
            if item.item_id.is_empty() || item.resource_class.is_empty() || item.unit.is_empty() {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} has an empty identifier, resource class or unit"
                )));
            }
            if item.total == 0 {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} has zero total quantity"
                )));
            }

            let active_sum = active_sums.get(item_id.as_str()).copied().unwrap_or(0);
            if item.reserved != active_sum {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} reserved counter {} does not equal the sum of Active reservation quantities {active_sum}",
                    item.reserved
                )));
            }
            let delivered_sum = delivered_sums.get(item_id.as_str()).copied().unwrap_or(0);
            if item.delivered != delivered_sum {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} delivered counter {} does not equal the sum of Delivered reservation quantities {delivered_sum}",
                    item.delivered
                )));
            }

            let accounted = item.reserved.checked_add(item.delivered).ok_or_else(|| {
                invariant_violation(format!(
                    "stock item {item_id:?} reserved + delivered overflows"
                ))
            })?;
            if accounted > item.total {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} has reserved + delivered = {accounted} > total {}",
                    item.total
                )));
            }
            let expected_available = item.total - accounted;
            if available_of(item) != expected_available {
                return Err(invariant_violation(format!(
                    "stock item {item_id:?} available drifted: saturating result {} != exact result {expected_available}",
                    available_of(item)
                )));
            }
        }

        Ok(())
    }
}

/// Returns `total - reserved - delivered`, saturating at zero.
fn available_of(item: &StockItem) -> Quantity {
    item.total
        .saturating_sub(item.reserved)
        .saturating_sub(item.delivered)
}

/// Rejects an empty identifier-like argument as an internal invariant guard.
fn ensure_non_empty(value: &str, field: &str) -> Result<(), AllocationError> {
    if value.is_empty() {
        return Err(invalid_argument(format!("{field} must not be empty")));
    }
    Ok(())
}

/// Builds an [`AllocationError::InvalidArgument`].
fn invalid_argument(detail: impl Into<String>) -> AllocationError {
    AllocationError::InvalidArgument {
        detail: detail.into(),
    }
}

/// Builds an [`AllocationError::InvariantViolation`].
fn invariant_violation(detail: impl Into<String>) -> AllocationError {
    AllocationError::InvariantViolation {
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests;
