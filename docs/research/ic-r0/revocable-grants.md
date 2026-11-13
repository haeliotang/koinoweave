<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 revocable / delegated grants (research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

Authorities may name a `revocable_by` member. That member can revoke the authority
without holding a global `revoke` authority. This models a limited delegated
revocation path, not a real-world signature or legal power.

## Scenario `grant_revoke`

1. Alice grants Dan `borrow saw`, with `revocable_by = carla`.
2. Dan borrows and returns `saw`.
3. Eve tries to revoke; rejected `REJECTED_NO_AUTHORITY`.
4. Carla revokes without any global revoke authority.
5. Dan's next borrow is rejected `REJECTED_UNAUTHORIZED`.

## Invariant

- `revoked_authorities_inactive`: a revoked authority is inactive, and past valid
  commitments remain valid.
- `revocable_by` must name an active member at grant time.

## Boundaries

- Revocation is prospective; it does not erase the historical valid borrow.
- There is no signature proving Carla really approved revocation.
- `revocable_by` is a single member, not a collective/threshold body.
- A real revocation system needs authentication, notification, dispute and
  interoperability design.
