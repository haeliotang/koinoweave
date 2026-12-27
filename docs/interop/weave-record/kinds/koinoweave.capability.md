<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# `koinoweave.capability` — registration draft

**Status:** draft for future submission; **not registered** by Hyphaweave. Unknown
kind → `N_KIND_UNKNOWN_OPAQUE`.

## Purpose

This kind carries a KW-001 capability. Under `--scope receipts` only capabilities referenced by an exported receipt are present (minimal disclosure); under `--scope ledger` every admitted capability is present (full-chain audit).

## Envelope

- `kind`: exactly `koinoweave.capability`
- `id`: `envelope_id` of the body. An id names one record of this origin, but issuers number their own artifacts, so an id can be
  used twice. The first artifact in the ledger has it; a later one gets a stable opaque id (32 hex), and the body still holds its own.
- `stage`: `proposed` in this adapter; the local kernel's admission decision is not a
  Hyphaweave `accepted` decision. `recorded_at` = stored `imported_at_unix`.
- `actor`: exporting device key, type `device`.
- `labels.sensitivity`: `personal`, with a persistent 16-byte base64url salt (see ADR 0006).

## Body

The complete KW-001 canonical JSON object, unwrapped:

```json
{"authority": {…}, "capability": {…}, "constraints": {…}, "envelope_id": "…",
 "protocol": "kw-capability", "signature": {…}, "source": {…}, "version": "0.1.0"}
```

The J1a byte-fidelity test checks that WR-CJ(body) equals the stored KW-CJ bytes. If
that comparison fails, export fails; the adapter does not silently fall back to a string.

## References

None. The receipt points at the capability with `receipt_of`.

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

Draft schema: [schemas/koinoweave.capability.schema.json](schemas/koinoweave.capability.schema.json)
(capability body schema). The schema is non-normative
until the kind is registered by Hyphaweave.

## Test vectors

The J1a sample containers under `fixtures/weave-record/j1/container-1` and
`container-2` contain this kind; the expected verifier results are in
`fixtures/weave-record/j1/expected.md`.
