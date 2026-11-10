<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# `koinoweave.ledger-event` — registration draft

**Status:** draft for future submission; **not registered** by Hyphaweave. Unknown
kind → `N_KIND_UNKNOWN_OPAQUE`.

## Purpose

Carry one entry of Koinoweave's hash-chained event log so a recipient can recompute
`event_id`, `hash` and the chain without trusting the exporter's interpretation. The
event payload is a Koinoweave-internal serialization; it is not interpreted by H0.

## Envelope

- `kind`: exactly `koinoweave.ledger-event`
- `stage`: `proposed` in this adapter.
- `actor`: exporting device key, type `device`.
- `labels.sensitivity`: `internal`.

## Body

| Member | Type | Rule |
| --- | --- | --- |
| `seq` | integer ≥ 1 | 1-based local chain position |
| `event_id` | string | exact Koinoweave `sha256:` event id |
| `prev_hash` | string | exact predecessor hash |
| `event_hash` | string | exact stored event hash |
| `ledger_kind` | string | exact Koinoweave event kind tag |
| `payload_json` | string | **exact** payload string; not parsed or re-serialised |
| `created_at_unix` | integer | local wall-clock seconds recorded at append |

The `payload_json` member is a string precisely because Koinoweave's event hash is
computed over that string, which is not required to be canonical JSON. J1a's test
recomputes the event ids, hashes and full chain from these exported bodies.

## References

Receipts may point at an event with `derived_from`; the event itself has no refs.

## Errors

No body-specific H0 errors (unknown kind). Envelope/signature/reference errors follow
the parent specification.
