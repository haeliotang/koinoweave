<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 expiring authorities (research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

Authorities may carry `expires_at`, an **event-sequence** deadline. The model checks
expiry after each recorded event, so a grant can become inactive without an admin
action.

## Scenario `grant_expiry`

1. Alice grants Dan a temporary `borrow saw` authority expiring after three events.
2. Carla records a dispute (sequence advances).
3. Dan borrows `saw` while the authority is still valid.
4. The borrow event reaches the deadline; the authority becomes inactive.
5. Dan returns the tool, but a second borrow is rejected with
   `REJECTED_UNAUTHORIZED`.

The event replay applies the same expiry rule, so state hashes match.

## Boundary

- Expiry is measured in **recorded event sequence**, not wall-clock time.
- There is no trusted clock, timezone, scheduling or grace-period semantics.
- A deadline reached during an event is applied after that event; the model does not
  claim atomic real-time expiry.
- Expiry is not a real-world revocation proof; revocation still needs governance and
  communication.

## Invariant

`expired_authorities_inactive`: no authority is active after its recorded deadline.
