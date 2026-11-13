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
- `id`: a random 128-bit opaque hex id, persisted per event; it is not derived from
  the event content and is the only event identity exposed by receipts-scope refs.
- `stage`: `proposed` in this adapter. `recorded_at` = stored `created_at_unix`.
- `actor`: exporting device key, type `device`.
- `labels.sensitivity`: `personal`, with a persistent 16-byte base64url salt.

## Body

| Member | Type | Rule |
| --- | --- | --- |
| `seq` | integer ≥ 1 | 1-based local chain position |
| `event_id` | string | exact Koinoweave `sha256:` event id; ledger scope body only |
| `prev_hash` | string | exact predecessor hash |
| `event_hash` | string | exact stored event hash |
| `ledger_kind` | string | exact Koinoweave event kind tag |
| `payload_json` | string | **exact** payload string; not parsed or re-serialised |
| `created_at_unix` | integer | local wall-clock seconds recorded at append |

The `payload_json` member is a string precisely because Koinoweave's event hash is
computed over that string, which is not required to be canonical JSON. J1a's test
recomputes the event ids, hashes and full chain from these exported bodies.

## References

Receipts may point at an event with `derived_from`; the event itself has no refs. The
ref uses the opaque event id, salted WR digest and the same event's origin; this is
the single controlled provenance exception under L9. The original KW `event_id` is
never exposed by that ref, and salted digests outside `derived_from` are unauthorized
disclosures. Opaque ids and salted digests are stable across packages by decision,
so cross-package linkability is permitted and disclosed, not denied.

## Errors

No body-specific H0 errors (unknown kind). Envelope/signature/reference errors follow
the parent specification.

## Security considerations

The body is opaque to H0 but not to Koinoweave. Receipts and capabilities are signed
by their own KW keys; the exporter also labels them `personal` with a persistent salt.
Do not treat the `weave-record/1` container signature as a replacement for the KW
signature: both are checked by different layers. `payload_json` may contain free text
and must never be interpreted as trusted instructions by a receiver.

## JSON Schema

Draft schema: [schemas/koinoweave.ledger-event.schema.json](schemas/koinoweave.ledger-event.schema.json)
(ledger-event body schema). The schema is non-normative
until the kind is registered by Hyphaweave.

## Test vectors

The J1a sample containers under `fixtures/weave-record/j1/container-1` and
`container-2` contain this kind; the expected verifier results are in
`fixtures/weave-record/j1/expected.md`.
