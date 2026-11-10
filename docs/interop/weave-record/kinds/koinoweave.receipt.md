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
- `stage`: `proposed` in this adapter. KW-002 has no settled state; a future adapter
  must justify any stronger stage.
- `actor`: the exporting device key, `actor.type = device`.
- `sigs`: not required for `proposed`; the container manifest signature covers the
  record.
- `labels.sensitivity`: `internal` in this adapter; no personal identifier is mapped.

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
  `causality.parent_event_digests`.

Unresolved references are omitted; the receipt remains valid as an opaque record.

## Errors

No body-specific errors are emitted by H0 because the kind is unknown. Envelope,
signature, authorisation and reference errors follow the parent specification.
