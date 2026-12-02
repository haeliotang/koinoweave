<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0007 — `weave-record/1` import and KW-001 derivation from Axioweave grants (J2b)

**Status:** implemented candidate for J2b; non-normative with respect to the Hyphaweave
specification. Builds on ADR 0006 (export).

## Context

J2 closes a loop between three projects. Axioweave exports a human-signed `weave.grant`
(J2a, Axioweave `085f307`) whose grantee is a Koinoweave capability issuer key. Koinoweave
receives the container, verifies it with the Hyphaweave reference verifier, turns the grant
into a KW-001 capability that the existing admission path accepts, delivers against it, and
exports the capability with a `derived_from` reference back to the grant, optionally carrying
the grant's original bytes.

Koinoweave had only the export side (`kw-bridge-weave`, ADR 0006). The receiving side follows
the semantics Traceweave settled for J1b (rulings F1–F9, fixes K1–K4), written again here for
this repository rather than copied.

## Decisions

### Crate and verifier

- New crate `crates/kw-weave-intake` (AGPL-3.0-or-later): import, weave keyset, pending
  trust, grant view, issuer, derivation and the carry list. `kw-bridge-weave` keeps the export
  side; J2b adds only the two export changes below, `cosign_program` and its error codes.
- The verifier is the Hyphaweave library `hyphaweave-verify`, a git dependency pinned to the
  full rev `61244dbd08da0ea9f85b86f48f39fb4c0acfcf8d` (`HYPHAWEAVE_REV`, checked against
  `Cargo.lock` by a test), default features only. Its `test-hooks` feature and the command-line
  crate `hyphaweave-verify-rs` (which enables it) are never dependencies;
  `scripts/check_no_test_hooks.sh` proves both, with positive controls. `deny.toml` allows git
  from that one repository and nothing else.
- Options are assembled as the command line does: the keyset directory always exists, so
  `keyset_supplied = true` even when it is empty; no TSA trust anchors; `previous` from the
  local chain. Wherever a stored report is compared with the command line, the command line is
  given `--keys <the same directory>`. A verifier usage error is a refusal (audited, no report
  stored).

### J1b rulings in this repository

| Ruling | Here |
|---|---|
| F1 placement | a library crate plus `kw weave ...` subcommands; no daemon or UI change |
| F2 pinning | git dependency, 40-hex rev, `Cargo.lock` committed, `--locked` |
| F3 samples | Koinoweave is private, so the J2a samples and the J2 exports are checked in under `fixtures/weave-record/j2/` (Apache-2.0, `REUSE.toml`) |
| F4 trust roots | `kw weave keyset add` is an explicit operator action; the keyset is device-local (0700) and never migrates |
| F5 non-valid | `invalid` and ineligible `unverifiable`: refused, report and audit row kept, original not stored. Eligible `unverifiable`: pending trust (below) |
| F6 chains | missing predecessor: refused; new chain head for a known origin: accepted and flagged; fork: accepted, flagged, exit 4 |
| F7 projection | nothing is projected into Koinoweave's domain tables; the grant view is a read-only view over the side tables |
| F8 `readable/` | the zip form is stored whole; for the directory form `readable/` is never read or stored |
| F9 erasure | not in this slice; stored originals are kept as received |
| K1 pending | narrowed further, see "Pending trust"; a later valid arrival of a pending manifest is accepted and supersedes the pending entry |
| K2 root `readable` | a directory becomes an empty `readable/` in staging, so the stored report equals the command line's; a regular file becomes an empty file (H1: `E_CONTAINER_ENTRY`, refused); anything else is refused before verification |
| K3 swaps | every received file is opened `O_NONBLOCK \| O_NOFOLLOW`, `fstat` must show a regular file with the `lstat` device and inode, then non-blocking is cleared; a name that vanishes or changes meanwhile is a refusal (KWW-2005) |
| K4 | audit rows carry decision, codes and report sha256; `kw weave verify` re-verifies and compares report bytes (a changed stored byte reports not reproduced); a valid report without readable manifest facts is refused |

### Two kinds of trust

1. **The weave keyset** (`kw weave keyset add|list|remove`): `weave.key.declared` files given
   to the verifier as `--keys` (§14.1). Only `human` and `organization` declarations are
   accepted (agent, device and program declarations are refused, KWW-2008); a key id whose
   class or window conflicts, or a second file with other bytes for the same key id, is
   refused (KWW-2009). It decides which received containers verify.
2. **The KW-001 issuer trust store** (`kw trust add`, `trusted_issuers`): which issuer keys
   may sign capabilities this device admits. `kw weave issuer init` registers the issuer
   through the same function `kw trust add` uses; there is no second insertion path.

The help texts of both commands say they are different things.

### Import

`kw weave import <dir|zip>` copies the input completely into a private staging directory
(atomic: journal row, `.partial` temporaries, fsync, rename, `flock`); the staged copy is what
is verified and what is stored. The receiver's own cap is 64 MiB per container
(`DEVICE_MAX_CONTAINER_BYTES`, as Traceweave); the §13 limits are H1's. `previous` is the
stored original of the accepted import whose manifest the target links. Decisions:

- H1 `valid` → accepted. Nothing else is ever accepted: import ⊆ H1 valid.
- H1 `invalid` or a usage error → refused (KWW-2001 / KWW-2003).
- H1 `unverifiable` → pending trust when all four conditions below hold, else refused
  (KWW-2002).

Accepted originals are stored as received (§11.11): directory form file by file, zip form as
the zip. The side tables (schema v5, additive) index each record (origin, id, kind, digest,
verdict, notices; for `weave.grant` the action and, for revocations, `revokes` and
`effective_at`), the chain heads per origin, the H1 report bytes and their sha256.

### Pending trust

A container goes to the pending-trust area only when **all** hold:

1. the verdict is `unverifiable`, `container.errors` is empty and no record is `invalid`;
2. every non-valid record is `unverifiable` with errors ⊆ {`E_KEY_UNTRUSTED`,
   `E_KEY_UNKNOWN`}, and every `E_KEY_UNKNOWN` comes with `N_KEY_UNDECLARED` (without a keyset
   only the declarations report `E_KEY_UNTRUSTED`; the records they sign report
   `E_KEY_UNKNOWN` with `N_KEY_UNDECLARED`, §5.3, J2a N2);
3. adding the container's own `human` / `organization` declarations that reported
   `E_KEY_UNTRUSTED` to the keyset — in memory only, as files named `sim-<digest hex>.json`
   sorted with the keyset by name — and verifying again with the same `previous` gives
   `valid` (a usage error refuses);
4. the inputs are the import's own: a missing predecessor was already refused, and `previous`
   is never dropped to make a container eligible.

Condition 3 is decisive; 1 and 2 are pre-screens. Measured on the 91 `unverifiable` container
vectors of 61244db when the brief was written: 1 and 2 let 18 through, which simulate to 6
valid, 9 unverifiable, 2 invalid and 1 usage error; none of those stopped by 1 and 2 simulate
to valid. This slice's runner (G5a) reproduces it: over all 685 container vectors the import
decision accepts exactly the 125 H1-valid cases and sends exactly six to pending trust.

Pending is not acceptance and does not weaken import ⊆ H1 valid. `kw weave pending list`
shows the declarations condition 3 added; nothing is added to the keyset automatically.
`kw weave pending promote` re-judges the stored bytes with the current keyset exactly as
import does and accepts only `valid` (KWW-2012 otherwise). In practice pending happens only at
a chain start; a successor is re-imported after its predecessor is promoted (importing it
while the predecessor is pending is refused, KWW-2004). A container whose root declaration is
not inside it cannot be pending: trust first, then import.

### Grant view and issuer

`kw weave grants` lists received `weave.grant` records with `body.action = "grant"`,
de-duplicated by (origin, id, digest); revocations are shown only as the reason a grant is
revoked; every grant shows granter, single human signature, grantee, kinds, actions, window,
expiry, revocation, "same id, different bytes", the derivation if any, and whether it is
derivable now (the result of the same check `derive` runs).

`kw weave issuer init` creates (or, with `--adopt`, takes) the issuer key: outside the
database, 0600, `O_NOFOLLOW`, create-new; it is registered in the issuer trust store with the
built-in policy (below) and writes a self-signed `program` declaration owned by the KW
organization owner key. `kw weave owner cosign-program` adds the owner co-signature and
accepts only a `program` declaration owned by that owner and signed exactly once by its own
key (device, human, organization and agent declarations are refused, KWW-3017);
`cosign_device` is unchanged. `kw weave issuer ingest` checks both signatures and enables the
declaration; later exports include it.

### Derivation: the twelve checks

`kw weave grant derive --grant <digest> --issuer-key <file> --out <file>`; any failed check
refuses with the code shown, in this order:

| # | Check | Code |
|---|---|---|
| 1 | the grant is known (by digest) and re-verifies now: the latest accepted container holding it, current keyset, its stored predecessor; the grant record must be `valid` (no cached verdict) | KWW-3001 / KWW-3002 |
| 2 | human single-signed root grant: `body.action = "grant"`, no `actor.grant` (not a sub-grant), `actor.type = "human"`, `stage = "accepted"`, exactly one signature, by `actor.key`, and no `N_NO_HUMAN_SIGNATURE`. Human + organization signatures are valid under H1 61244db (S6/F1b) and refused here | KWW-3003 |
| 3 | evidence: kind `axioweave.ticket-handoff`; its origin, id, kind and digest resolve to a `valid` record in the same stored original. Only the reference is checked; the evidence body (personal) is never read, stored or projected | KWW-3004 |
| 4 | revocation: a `valid` revocation of this (origin, id, digest) in any accepted import refuses, whatever its `effective_at` (past or future). Pending imports do not count | KWW-3005 |
| 5 | window: now within `[valid_from, valid_until]`; an open-ended grant is refused | KWW-3006 |
| 6 | grantee: `grantee.key` is the issuer key's id, the issuer is registered in the trust store (not revoked) and its declaration is ingested | KWW-3007 |
| 7 | `koinoweave.capability` ∈ `kinds` and `propose` ∈ `actions` (a project convention; the verifier does not check it, G1) | KWW-3008 |
| 8 | scope (J2a design §3.2): split at the first `=`; `koinoweave.ticket_ref`, `koinoweave.resource_class`, `koinoweave.unit`, `koinoweave.maximum_quantity` exactly once each; any other `koinoweave.` key refused; strings without that prefix ignored; values valid for the KW-001 schema; quantity decimal, unsigned, no leading zero, 1..10^9, copied unscaled | KWW-3009 |
| 9 | mapping: only `AUTHORIZE_TICKET_HANDOFF` → `RELEASE_RESOURCE` is connected (`kw-bridge-aw`), fixed by the Axioweave contract for this evidence kind; every other action stays `NotConnected` (`KW-6005`) | KWW-3010 |
| 10 | one derivation per grant: **a second derivation is refused** (not answered with the existing KW-001), so a rerun cannot be mistaken for a second authorization | KWW-3011 |
| 11 | one derivation per `ticket_ref`: another grant of the same origin with the same ticket refuses both | KWW-3012 |
| 12 | one (origin, id) with more than one digest refuses every grant of that id | KWW-3013 |

The KW-001 envelope:

| Field | Value |
|---|---|
| `version` | `0.1.0` |
| `envelope_id` | UUIDv4 form of SHA-256(`koinoweave weave grant derive/1\n` ‖ grant digest ‖ `\n` ‖ issuer key id), first 16 bytes, version and variant bits set — the same grant and issuer always give the same id |
| `source` | `system` `axioweave`, `contract_version` `weave-record/1`, `record_digest` the grant's WR digest |
| `authority` | from the issuer's trust-store registration; `authorization_digest` the grant's WR digest |
| `capability` | `ticket_ref`, `resource_class`, `unit`, `maximum_quantity` from the scope; `action` `RELEASE_RESOURCE` |
| `constraints` | `not_before` = the grant's `valid_from` (as written); `expires_at` = the earlier of the grant's `valid_until` and the issuer registration's end; `maximum_offline_uses` 1, `minimum_witnesses` none, `allow_pending_review` true, `time_policy` `STRICT` (the built-in policy `koinoweave weave grant derivation/1`, whose canonical JSON digest is the registration's `policy_digest`). Nothing is read from the grant's free text |

The window is always a subset of the grant's. The issuer registration must be in force at
derivation time, but its start does not move `not_before`: the kernel's trust check does not
look at a registration's start, and a capability whose `not_before` is later than the device's
time anchor is quarantined for boundary uncertainty (`KW-6002`), which made a freshly
registered issuer unusable for a grant already in force.

The envelope is signed with the existing KW-001 signing code and handed to
`Device::import_capability`, the function `kw capability import` calls; nothing is inserted
around it. The output file is written create-new; an existing file with identical bytes is
accepted, so a rerun after a crash completes (fault points after signing, after admission and
before recording are tested; one grant never has two KW-001). Then one transaction records
grant (origin, id, digest, `ticket_ref`) → KW-001 (envelope id, digest) and an audit row.
Delivery and KW-002 receipts are unchanged.

### Referring back, and carrying

- Every `koinoweave.capability` record of a derived KW-001 carries, in both export scopes,
  `refs: [{"rel": "derived_from", "ref": {origin, id, "kind": "weave.grant", digest}}]`. The
  record is `personal` as in J1a, so its level is at least the grant's (§8.4). Records not
  derived from a grant are byte-identical to before (J1 regression, below). An ingested issuer
  declaration is exported with the device and owner declarations.
- `kw weave export --carry-received` (off by default) also puts the original bytes of each
  grant used for a derivation, and of the human declaration of its signer, into the container
  (§11.2, §11.11). The bytes are read from the stored original and must hash to the indexed
  digest, otherwise the whole export is refused (KWW-1005); they are never parsed and
  re-serialized. Personal records (the Axioweave evidence) are never carried (KWW-1006).
- With carrying on, the receiver must trust the Axioweave organization key as well, or the
  whole container is `unverifiable` (§14.3 / §14.4, gap G2). The help text says so. Without
  carrying the reference is `missing` (`N_REF_MISSING`, `N_LABEL_PROPAGATION_UNCHECKED`) and
  the container stays `valid` under the Koinoweave owner key alone.

### Error codes

Only under `KWW-`, as ADR 0006 "Error codes" requires: the frozen `KW-` registry is not used,
nothing is renumbered or reused, and the checks in `crates/kw-bridge-weave/src/error.rs` cover
every new code (`codes::ALL`).

| Group | Codes |
|---|---|
| `KWW-1xxx` export | 1005 carried original's digest mismatch, 1006 record may not be carried, 1007 issuer declaration unusable |
| `KWW-2xxx` import, keyset, pending trust | 2001 invalid, 2002 unverifiable and not eligible, 2003 verifier usage error, 2004 predecessor missing, 2005 input refused (symbolic link, FIFO, device, swapped while read), 2006 too large, 2007 fork (accepted, exit 4), 2008 keyset declaration refused, 2009 keyset conflict, 2010 unknown keyset key, 2011 unknown pending import, 2012 promotion not valid, 2013 unknown import, 2014 not reproduced, 2015 intake storage |
| `KWW-3xxx` issuer and derivation | 3001–3013 the twelve checks above, 3014 admission refused by the kernel (or output file conflict), 3015 issuer refused, 3016 issuer key file, 3017 cosign-program on a non-`program` declaration |

Unlike the J1a codes (ADR 0006: never printed by `kw`), every J2b code is printed on stderr as
`kw error: [KWW-xxxx] ...`. J1a export errors keep their wording. Exit codes of import and
promote: 0 accepted, 1 refused, 2 usage, 3 pending, 4 fork.

### J1 regression guarantee

Exports of a database that has no derived capability are byte-identical to J1a's (salts and
opaque ids are stored per record and reused). With derivations and without carrying, the
container differs only by the issuer declaration and the derived records. The J1 sample
manifests in `fixtures/weave-record/j1/` are unchanged. Schema v5 is additive; v1–v4 and the
ledger event kinds are untouched.

### Trust boundary

Koinoweave cannot see Axioweave's commitments. Axioweave guarantees, and Koinoweave does not
check:

- the commitment is ACTIVE and APPROVED (decision 2026-11-28 #4 ③);
- a commitment has at most one unrevoked grant (decision 2026-11-28 #7,
  `AXW_COMMITMENT_GRANTED`);
- a re-authorization's evidence is pinned to the earliest APPLIED event (decision 2026-11-28
  #4 ⑤).

Koinoweave guards only that each grant and each `ticket_ref` is derived once. J2a's own limit
applies: after `grant ingest` Axioweave no longer re-checks the commitment state (J2a design
§9).

### Quantity unit (known limit)

KW-001 `maximum_quantity` counts `unit`s (`docs/protocols/kw-001-capability.md`). Axioweave
writes `total_obligated_minor` one to one (J2a design §3.2; decision 2026-11-28 #4 ②). Neither
side defines a scale for non-money units; Koinoweave copies the signed value and does not
convert. The meaning is open.

### Expired grants

An expired grant is refused (KWW-3006) and shown as expired. Whether its commitment is then
released belongs to the revocation slice.

### Known limits

- Revocation is honoured only when the revocation record is inside an accepted import; a
  revocation that never reaches this device has no effect here.
- Pending trust is available only at a chain start.
- Neither the issuer key nor its trust-store registration can be rotated or revoked from
  `kw` (`kw trust` has only `add` and `list`). A registration marked revoked in storage makes
  derivation refuse (KWW-3007).
- `kw-cli` has no `--tsa-trust`; L2 timestamp anchors are not used on import.
- The keyset accepts only human and organization declarations; containers whose verdict
  depends on a locally trusted agent, device or program declaration (for example the vector
  `key-lifecycle/redeclare-class-conflict`, invalid under the full vector keyset) are judged
  without it, and may become pending instead of refused. Promotion still requires `valid`.
- `docs/protocols/kw-001-capability.md` line 9 still says "`[NOT IMPLEMENTED]` real Axioweave
  issuance". That document is frozen and is not changed here; whether to amend it is the
  founder's decision.

### Specification observations

Against §3 of the J2 decision draft (G1–G8) and J2a N1–N4:

- G1 confirmed: the capability record (device-signed) can express the grant only as
  `derived_from`; grantee, kinds, actions and window coverage are checked only here.
- G2 confirmed: carrying makes the whole container `unverifiable` unless the receiver also
  trusts the Axioweave organization key.
- G4 confirmed: the quantity and resource bounds are a `scope` string convention.
- G6 confirmed: a revocation does not affect `derived_from` references; this repository
  refuses derivation from a revoked grant and leaves issued KW-001 to the revocation slice.
- N2 confirmed: without a keyset the grant reports `E_KEY_UNKNOWN` + `N_KEY_UNDECLARED`;
  pending-trust condition 2 is written for it.
- N3 observed in tests: `cosign-program` output is a `program` declaration; without the owner
  co-signature it is `invalid` (`E_KEY_DECLARED_NOT_COSIGNED`), so ingest requires both
  signatures.
- New: a sub-grant (agent actor with `actor.grant`) that H1 judges `valid` is refused by
  check 2 only; the verifier has no notion of "root grant".
- New: a human + organization double-signed grant is `valid` for both 61244db verifiers; only
  check 2 refuses it.
