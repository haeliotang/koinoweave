<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# `koinoweave.capability` — registration draft

**Status:** draft for future submission; **not registered** by Hyphaweave. Unknown
kind → `N_KIND_UNKNOWN_OPAQUE`.

## Purpose

Carry a KW-001 capability that a receipt references. Only referenced capabilities are
exported (minimal disclosure); the adapter does not export unreferenced capabilities.

## Envelope

- `kind`: exactly `koinoweave.capability`
- `stage`: `proposed` in this adapter; the local kernel's admission decision is not a
  Hyphaweave `accepted` decision.
- `actor`: exporting device key, type `device`.
- `labels.sensitivity`: `internal`; no person identifiers are mapped.

## Body

The complete KW-001 canonical JSON object, unwrapped:

```json
{"authority": {…}, "capability": {…}, "constraints": {…}, "envelope_id": "…",
 "protocol": "kw-capability", "signature": {…}, "source": {…}, "version": "0.1.0"}
```

The J1a byte-fidelity test checks that WR-CJ(body) equals the stored KW-CJ bytes.

## References

None. The receipt points at the capability with `receipt_of`.

## Errors

No body-specific H0 errors (unknown kind). Envelope/signature/reference errors follow
the parent specification.
