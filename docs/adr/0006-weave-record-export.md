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
- `stage`: `proposed` for receipts, capabilities and ledger events. Here `proposed`
  means **the exporter does not claim the event was accepted**, not "awaiting approval".
  KW-002 is provisional and has no `SETTLED` state. Key declarations use the
  registered `accepted` requirement.
- `recorded_at`: the time the source system wrote the record into its own storage.
  For receipts this is the stored `received_at_unix`; capabilities use
  `imported_at_unix`; ledger events use `created_at_unix`.
- `occurred_at`: for receipts only, the stored `executed_at_unix` (when execution was
  claimed to occur).
- `labels`: `{"sensitivity":"personal"}` on receipts, capabilities and ledger events,
  because capabilities carry `issuer_id`, events may carry free text and receipts
  carry witness key ids. Every personal record carries a 16-byte base64url `salt`;
  salts are persisted in `weave_record_salts` and reused for the same
  (origin, kind, id), so repeated exports preserve the record digest. The export
  refuses any record mapped to `local-only` (test hook covers the refusal path).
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
  exposed through `Device::local_public_key_bytes`. The kernel has no arbitrary-byte
  signing API: it exposes only `sign_weave_record_digest` and
  `sign_weave_manifest_digest`, which validate a `sha256:` digest and add the
  domain prefix themselves.
- The owner key is an organization-class Ed25519 key created outside the database by
  `kw weave owner init`; `owner.key` is opened with `create_new` and mode `0600` from
  the first byte. It lives in a private directory; the public keyset is a separate
  `--keyset-out` directory (default `<out>.keyset`). It never enters the Koinoweave
  database, `secrets` table or export.
- `kw weave owner cosign` writes `data_dir/weave/device-declaration.json` (device
  self-signature + owner co-signature) and a public copy of the owner declaration at
  `data_dir/weave/owner-declaration.json`. The declaration id contains the device key
  id and a fresh UUID; an existing declaration is refused unless `--replace` is
  passed, which creates a new id.
- Export uses only the sealed device key. The verifier's local keyset contains the
  owner declaration; the container also carries it so that an unkeyed run resolves
  the owner and reports `E_KEY_UNTRUSTED`, not merely `E_KEY_UNKNOWN`.
- Sample fixtures contain only published public declarations; no device private key
  or owner private key is committed. The declared fixture owner key is a
  test-only public declaration, not a secret.

### Container and chain

- L0 only. L1 is not claimed: §11.2.1 requires a unique `chain_index` for every
  manifest entry; Koinoweave's internal chain covers events, while receipts and
  capabilities are embedded in event payloads and have no unambiguous position.
- `manifest.json`, `records/<digest>.json` and `signatures/manifest.sig.json` use
  canonical JSON plus one LF; digests are over bytes without the LF.
- `--scope ledger` (default) exports all receipts, all ledger events and every
  capability (full-chain audit; ADR records that all capabilities are exposed).
  `--scope receipts` exports receipts and only referenced capabilities, no events
  (minimal disclosure).
- Export state and history are in the additive SQLite tables `weave_export_chain`
  and `weave_export_chain_history` (schema v4), keyed by `(origin, scope, epoch)`.
  Ledger and receipts exports have independent chains; `--new-chain` starts a new
  epoch and preserves history. The new manifest is recorded as pending, including
  the temp path, **before** the temp container is written. Recovery reads
  `manifest.json` from a directory or zip: a matching digest is promoted; a surviving
  temp file means rename never happened and is deleted with the pending row; a
  mismatched target is an error. An advisory `flock` prevents concurrent exports and
  is released by the kernel on process death. If history exists but its scoped state
  row is missing, export refuses unless `--new-chain` is passed.
- Container output is written to a temp path, fsynced, then renamed; `--out` may be
  a directory or a stored zip.
- Records are split by both the configured count (default 5000) and the
  per-record 1 MiB / per-manifest 4 MiB checks. The count split is the implemented
  path; an over-large single record fails before writing, because splitting cannot
  make that record fit. Each split container carries the owner/device declarations
  so it remains independently verifiable. Zip width conversions are checked;
  entries stay below 65535 by splitting, so ZIP64 is not emitted. A v2 database
  cannot be opened by a v1 binary (expected downgrade refusal).
- The container writer is a small stored-zip implementation; no new compression or
  cryptography dependency is introduced. Zip and directory contents are fsynced
  before rename; the parent directory is fsynced after rename.
- `koinoweave.ledger-event` envelope ids are random 128-bit opaque ids persisted in
  `weave_record_opaque_ids`. The KW `event_id` remains only in the ledger body and
  is not exposed by receipts-scope `derived_from` references.

## L9 — Controlled Provenance Disclosure (Option A)

K7 requires `receipts[*].refs[rel=derived_from]` to retain the source relationship,
while the old L9 wording demanded `all_event_wr_digest_hits == 0` over every byte of
the receipts export. Those requirements conflict because the K7 ref carries a salted
WR event digest (L2 permits it). The architecture decision is **Option A**:

- Raw Koinoweave `events.event_id` is forbidden everywhere. This is distinct from
  the allowed opaque WR record `id`; the metrics and tests use the name
  `raw_koinoweave_event_id_hits`.
- Unauthorized WR event digests and authorization references are forbidden
  everywhere.
- The only permitted WR-event-derived digest is inside
  `receipts[*].refs[rel=derived_from]`. Its `origin`, persistent opaque WR record
  `id`, salted WR `digest` and optional `kind` must all refer to the **same actual
  ledger event**, not merely belong to independently valid sets. `kind`, when
  present, must be `koinoweave.ledger-event`; extra fields are rejected.
- The old `all_event_wr_digest_hits` metric is
  `SUPERSEDED_BY_L9_CONTROLLED_PROVENANCE`, not silently redefined.

Acceptance metrics: `raw_koinoweave_event_id_hits = 0`,
`unauthorized_wr_digest_hits = 0`, `unauthorized_authorization_ref_hits = 0`, and
`allowed_derived_from_count >= 0` with every existing `derived_from` valid. The J1a
fixed sample separately asserts `allowed_derived_from_count > 0` for path coverage;
this is not a general protocol requirement.

Stable-link decision: the same random 128-bit opaque WR record id, per-record
persistent salt and salted digest are permitted to remain stable across export
packages. This is deliberate: a receiver with equivalent record access can reproduce
and correlate provenance. It is a disclosed linkability choice, not a privacy
guarantee. Cross-package unlinkability is `NOT_ESTABLISHED` and must not be claimed.

Residual risk: salt entropy, scope, domain separation and cross-package correlation
are recorded here but not proven by the L9 structural test; a separate privacy
evaluation is required before any stronger claim.

## Error codes

The `KW-xxxx` registry (`crates/kw-contract/src/error.rs`, `docs/protocols/error-codes.md`) is
frozen (Gate G1). The weave bridge does not take numbers from it; it has its own namespace with
the prefix `KWW-` (Koinoweave weave bridge). The J1a revision first mapped its export errors to
`KW-7001`..`KW-7004`, which are already `ZK_NOT_IMPLEMENTED`, `NULLIFIER_SCOPE_REUSED` and
`DEV_ISSUER_DISABLED` in the registry (and `KW-7004` was unassigned there): a reader of `KW-7001`
could not tell a local-only export refusal from an unimplemented zero-knowledge proof. That
mapping is replaced; the strings were never printed by `kw` (the CLI wraps the error text
only), so no saved output depends on them.

| Code | `WeaveError` | Meaning |
| ---- | ------------ | ------- |
| KWW-1001 | `LocalOnlyExported` | A local-only record may not leave the device |
| KWW-1002 | `MissingDeviceDeclaration`, `DeviceDeclarationMismatch` | The co-signed device key declaration is absent or does not match the opened device key |
| KWW-1003 | `OutputExists` | The export target already exists |
| KWW-1004 | every other export error | I/O, limits, chain-state and container-write failures |

Rules:

- New bridge codes are added under `KWW-` only (`KWW-1xxx` export; later groups for import and
  derivation). They are never renumbered or reused, as for the registry.
- Nothing in this namespace may be added to, or look like, a `KW-xxxx` registry string. The
  tests in `crates/kw-bridge-weave/src/error.rs` check that every bridge code starts with
  `KWW-`, is not a registered `KW-` code, and that the four old strings do not occur in the
  bridge sources.

## Known risks

- `Device::storage()` still exposes the SQLite connection for reads and lets an
  in-process caller write SQL (including a crafted ledger event) through the existing
  public API. J1a did not change this main-branch surface; it is recorded here for a
  separate kernel-hardening task. The new J1a writes use typed `weave_*` methods,
  not a generic transaction hook.
- The sample fixtures are fixed but not yet reproducible from a deterministic seed
  (K8 gap).

## v2/v3 migration notes

- Schema v4 adds the opaque-id table. Existing v1/v2/v3 databases migrate forward;
  a v4 database cannot be opened by a v1/v2/v3 binary and will report the schema
  version error by design.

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

## Time and id details (J3/J12)

| Kind | `id` | `recorded_at` | `occurred_at` |
| --- | --- | --- | --- |
| `koinoweave.receipt` | `receipt_id` | stored `received_at_unix` | stored `executed_at_unix` |
| `koinoweave.capability` | `envelope_id` | stored `imported_at_unix` | absent |
| `koinoweave.ledger-event` | stored `event_id` | stored `created_at_unix` | absent |
| device `weave.key.declared` | `koinoweave-device-key-declared-<device-key-id>-<uuid>` | co-sign time | absent |
| owner `weave.key.declared` | `koinoweave-owner-key-declared` | owner init time | absent |

`stage = proposed` for project records means "the exporter does not claim acceptance",
not "awaiting an approval workflow". Imported receipts may have been executed by a
different device; the envelope actor is always the exporting device, not the receipt's
executor key. The KW receipt body retains the executor signature.

## J4/J5/J8/J9/J10 status in this revision

- J4 scopes and default ledger are implemented and tested.
- J5 state is in schema-v2 tables; pending state, lock, missing-state refusal, best-effort
  kill recovery and checked zip widths are implemented.
- J8 record-count split and declared limits are implemented; the default split is 5000.
- J9 silent body fallback is removed; draft kind schemas and vectors sections are added.
- J10 remains **not fully met**: the committed samples are valid and fixed, but there is
  no deterministic seed-to-container generator; the report records this gap.
