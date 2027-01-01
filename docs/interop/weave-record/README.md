<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave `weave-record/1` interop (J1a)

**History.** `kw` does not write `weave-record/1` any more. The same kinds and bodies are exported as
`weave-record/2` (`docs/adr/0015-weave-record-2.md`), with samples in `fixtures/weave-record-2/`.

This directory contains the **project-owned kind registration drafts** for
Koinoweave's J1a exporter. They are drafts, not submissions to Hyphaweave.
`koinoweave.*` kinds are intentionally unregistered in H0, so a conforming
`weave-record/1` verifier must treat them as opaque but still verify envelope,
references, signatures, labels and authorisation.

| Kind | Draft |
| --- | --- |
| `koinoweave.receipt` | [kinds/koinoweave.receipt.md](kinds/koinoweave.receipt.md) |
| `koinoweave.capability` | [kinds/koinoweave.capability.md](kinds/koinoweave.capability.md) |
| `koinoweave.ledger-event` | [kinds/koinoweave.ledger-event.md](kinds/koinoweave.ledger-event.md) |
| `weave.key.declared` (device and owner) | Hyphaweave registered kind; no project page |

Exporter: `crates/kw-bridge-weave`. Design decisions: `docs/adr/0006-weave-record-export.md`.
Samples and expected verifier results: `fixtures/weave-record/j1/`.

## Normative status

These pages follow §7.6's proposal shape but are **not** registered by Hyphaweave and
have not been submitted. They document what Koinoweave emits; they do not change the
Hyphaweave specification. The recipient verifier must report `N_KIND_UNKNOWN_OPAQUE`
for these kinds.

## Findings to feed back to Hyphaweave

1. **Owner resolution vs. trust-root error code (withdrawn finding).** The spec is
   unambiguous: an owner that cannot be resolved is `E_KEY_UNKNOWN`; `E_KEY_UNTRUSTED`
   is for a resolvable but untrusted owner. The old task gate was imprecise. J1a now
   reports whatever code the spec produces and the report gate accepts
   `unverifiable` with the spec's trust error code.
2. **Unregistered project kinds and body schemas.** §7.3 forbids body validation for
   unknown kinds, so Koinoweave's body pages are documentation, not verifier input.
   A future registration process should confirm that adding the schema later does
   not retroactively invalidate already-exported records.
3. **L1 for embedded records.** Koinoweave's chain covers events, while receipts and
   capabilities are embedded in event payloads. There is no unambiguous
   `chain_index` for every exported record, so the adapter claims L0. A future
   profile could define positions for embedded records.


## L9 decision

The architecture decision is **Option A: Controlled Provenance Disclosure**. Raw
Koinoweave `events.event_id` values, raw WR event digests and unauthorized
authorization references are forbidden; the sole
exception is `receipts[*].refs[rel=derived_from]`, which must carry an `origin`,
opaque event id, salted WR digest and optional kind that all identify the same source
event. Persistent salts/opaque ids are intentionally stable across packages; this
linkability is disclosed, and cross-package unlinkability is `NOT_ESTABLISHED`. The
old absolute `all_event_wr_digest_hits` metric is superseded. See ADR 0006 and the
revised `expected.md` metrics.
