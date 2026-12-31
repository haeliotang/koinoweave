<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# `koinoweave.receipt` — registration draft

**Status:** draft for future submission; **not registered** by Hyphaweave. A verifier
must treat it as an unknown kind and report `N_KIND_UNKNOWN_OPAQUE`.

## Purpose

Carry one complete KW-002 provisional execution receipt. The receipt asserts that a
device signed a claim that an operation occurred; witnesses may add attestation.
It is not a final settlement and does not prove physical delivery.

## Envelope

- `kind`: exactly `koinoweave.receipt`
- `id`: `receipt_id` of the body. An id names one record of this origin, but executors number their own artifacts, so an id can be
  used twice. The first artifact in the ledger has it; a later one gets a stable opaque id (32 hex), and the body still holds its own.
- `stage`: `proposed` in this adapter. `recorded_at` = stored `created_at_unix`. Here it means the exporter does not claim the
  receipt was accepted; KW-002 has no settled state.
- `recorded_at` = stored `received_at_unix`; `occurred_at` = stored
  `executed_at_unix`.
- `actor`: the exporting device key, `actor.type = device`.
- `sigs`: not required for `proposed`; the container manifest signature covers the
  record.
- `labels.sensitivity`: `personal` in this adapter, with a persistent 16-byte base64url salt (see ADR 0006).

## Body

The body is the complete KW-002 canonical JSON object, without a wrapper member:

```json
{"causality": {…}, "execution": {…}, "operation_id": "…", "privacy": {…},
 "protocol": "kw-execution-receipt", "receipt_id": "…", "resource": {…},
 "signature": {…}, "source_capability_digest": "sha256:…", "version": "0.1.0",
 "witnesses": []}
```

Known members are exactly the KW-002 receipt members. The body is not interpreted by
an H0 verifier for an unregistered kind; Koinoweave's J1a test additionally checks that
WR-CJ(body) equals the stored KW-CJ receipt bytes.

## References

- `receipt_of` → `koinoweave.capability` referenced by `source_capability_digest`;
- `derived_from` → `koinoweave.ledger-event` whose original event hash appears in
  `causality.parent_event_digests`. This is the **only** allowed location for a
  salted WR event digest (L9 Controlled Provenance Disclosure). The ref's `origin`,
  opaque id, digest and optional kind must identify the same actual source event;
  kind, when present, is `koinoweave.ledger-event`, and no extra fields are allowed.
  Raw Koinoweave `event_id` and raw WR digests remain forbidden. Salts and opaque
  ids are intentionally stable across packages, so cross-package linkability is
  disclosed and `NOT_ESTABLISHED` as a privacy claim.

Unresolved references are omitted; the receipt remains valid as an opaque record.

## Errors

No body-specific errors are emitted by H0 because the kind is unknown. Envelope,
signature, authorisation and reference errors follow the parent specification.

## Security considerations

The body is opaque to H0 but not to Koinoweave. Receipts and capabilities are signed by their own KW keys; the exporter also labels them `personal` with a persistent salt. The `derived_from` exception is controlled, not a general disclosure permission: salted digests outside that field are L9 failures, and no cross-package unlinkability is claimed. Do not treat the `weave-record/1` container signature as a replacement for the KW signature: both are checked by different layers. Free-text values in the body must never be interpreted as trusted instructions by a receiver.

## JSON Schema

Draft schema: [schemas/koinoweave.receipt.schema.json](schemas/koinoweave.receipt.schema.json)
(or the corresponding capability/ledger-event schema). The schema is non-normative
until the kind is registered by Hyphaweave.

## Test vectors

The J1a sample containers under `fixtures/weave-record/j1/container-1` and
`container-2` contain this kind; the expected verifier results are in
`fixtures/weave-record/j1/expected.md`.
