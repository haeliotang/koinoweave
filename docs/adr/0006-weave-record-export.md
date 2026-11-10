<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0006 — `weave-record/1` export adapter (J1a)

**Status:** implemented candidate for J1a; non-normative with respect to the
Hyphaweave specification. The kind names below are project-owned and **not**
registered in Hyphaweave; a conforming verifier treats them as opaque.

## Context

J1a requires Koinoweave to export its provisional receipts, the capabilities they
reference, its hash-chained ledger events, and a device-key declaration into a
`weave-record/1` L0 container. Traceweave J1b will receive and verify the container
using the Hyphaweave reference verifier and a local owner keyset.

Koinoweave's existing `kw-traceweave-export/1` remains unchanged: it is a plain
JSON carrier, not a `weave-record/1` container.

## Decisions

### Record kinds

| Koinoweave object | Kind | Body |
| --- | --- | --- |
| KW-002 receipt | `koinoweave.receipt` | the complete KW-002 canonical JSON object |
| KW-001 capability referenced by a receipt | `koinoweave.capability` | the complete KW-001 canonical JSON object |
| `events` row | `koinoweave.ledger-event` | `{seq,event_id,prev_hash,event_hash,ledger_kind,payload_json,created_at_unix}` with `payload_json` as the exact string |
| sealed device key | `weave.key.declared` | standard registered key declaration |
| organization owner key | `weave.key.declared` | standard registered key declaration, supplied in the local keyset and also carried in the container for owner resolution |

The receipt and capability body objects are not nested under a `canonical` member.
J1a's byte-fidelity test canonicalises the body with WR-CJ and compares it to the
stored KW-CJ bytes; both profiles have the same restricted RFC 8785 rules, so the
object form preserves the original signed bytes. If a future value cannot be
round-tripped, the exporter falls back to a JSON string body and the test fails.

### Envelope choices

- `origin`: `{"project":"koinoweave","instance":"<derived device key id>"}`.
- `actor`: the device key, `type: "device"`, for all project records.
- `stage`: `proposed` for receipts, capabilities and ledger events. KW-002 is
  provisional and has no `SETTLED` state; calling it `accepted` would overstate the
  evidence. Key declarations use the registered `accepted` requirement.
- `recorded_at`: the stored Koinoweave timestamp, formatted as a TS literal
  (`<seconds>.000Z`). It is a claimed time, not a trusted time.
- `labels`: `{"sensitivity":"internal"}` on project records. The rows contain
  resource/operation identifiers and evidence digests, not person identifiers; no
  `personal` or `local-only` label is inferred. The export refuses any record whose
  mapped labels are `local-only` (test hook covers the refusal path).
- `refs` on receipts:
  - `receipt_of` → the exported capability record referenced by
    `source_capability_digest`;
  - `derived_from` → any exported ledger-event record whose original Koinoweave
    event hash appears in `causality.parent_event_digests`.
  A reference whose target is absent is omitted rather than invented; capability
  digests that are not event hashes are not treated as events.
- `sigs`: absent on project records (the container manifest signature covers them).
  The device declaration carries the device self-signature and the owner
  co-signature; both are sorted by key id as required by §4.3.

### Keys and trust

- The device key is the existing sealed Koinoweave key; its public bytes are
  exposed only through `Device::device_public_key_bytes`, and signing goes through
  `Device::sign_device_message`.
- The owner key is an organization-class Ed25519 key created outside the database by
  `kw weave owner init`; private bytes live in `owner.key` (mode `0600`). It never
  enters the Koinoweave database, `secrets` table or export.
- `kw weave owner cosign` writes `data_dir/weave/device-declaration.json` (device
  self-signature + owner co-signature) and a public copy of the owner declaration at
  `data_dir/weave/owner-declaration.json`.
- Export uses only the sealed device key. The verifier's local keyset contains the
  owner declaration; the container also carries it so that an unkeyed run resolves
  the owner and reports `E_KEY_UNTRUSTED`, not merely `E_KEY_UNKNOWN`.
- Sample fixtures contain only published public declarations; no seeds, device
  private key or owner private key is committed.

### Container and chain

- L0 only. L1 is not claimed: Koinoweave's internal chain is over ledger events, and
  receipts/capabilities do not have a natural unique position on that chain. A
  claimed L1 would be unverifiable and would overstate the evidence.
- `manifest.json`, `records/<digest>.json` and `signatures/manifest.sig.json` use
  canonical JSON plus one LF; digests are over bytes without the LF.
- The previous manifest is persisted in `data_dir/weave/export-state.json`; the next
  export writes `previous/manifest.json` and `previous_manifest.digest` to continue
  the chain for one publisher. `--out` may be a directory or a stored zip.
- The container writer is a small stored-zip implementation; no new compression or
  cryptography dependency is introduced.

## Consequences

- J1b can verify the samples with the owner keyset and see only
  `N_KIND_UNKNOWN_OPAQUE` for project kinds (plus the expected no-human-signature
  notice on the organization/device declarations).
- The exporter is additive: no existing table migration, event kind or
  `kw-traceweave-export/1` behavior changed.
- L2 timestamps, erasure, consent, grants, encrypted export and J2 are out of scope.

## Spec findings

See `docs/interop/weave-record/README.md` and the J1a report for the detailed list.
The main conservative choices are: treating unregistered project kinds as opaque,
using `proposed` rather than `accepted` for provisional receipts, including the
owner declaration so trust failures are `E_KEY_UNTRUSTED`, and not claiming L1.
