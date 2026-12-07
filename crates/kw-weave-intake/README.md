<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# kw-weave-intake

Imports `weave-record/1` containers byte for byte, verified by the embedded Hyphaweave H1
verifier, and derives KW-001 capabilities from human-signed `weave.grant` records
(`docs/adr/0007-weave-record-import-and-grant-derivation.md`).

## Hyphaweave pin history

The verifier is the library `hyphaweave-verify`, pinned to one full commit in `Cargo.toml`,
`HYPHAWEAVE_REV` in `src/lib.rs` and `Cargo.lock` together. ADR 0007 is not edited when the
pin moves (its text records the pin of the J2b slice, `61244db`); this section is the record.

| Pin | Hyphaweave | Notes |
| --- | --- | --- |
| `61244dbd08da0ea9f85b86f48f39fb4c0acfcf8d` | S6 / B6 draft state (crate version 0.1.0) | J2b |
| `0a417e33487594ccd460faa7f6a2e56c89576a48` | v1.0.0, `weave-record/1` version 1.0 | KW-V1 |

### 61244db to 0a417e3

The range has 16 commits. Compared heading by heading, `CHANGELOG.md` at `61244db` already
holds B6 (curve25519-dalek 5.1.0, 2026-12-02), S6 (the three-valued ladder and the H1
families, 2026-11-28) and every S5 and earlier section; at `0a417e3` exactly one section is
new: **v1.0.0** (2026-12-06). So S6 and B6 are part of the old pin and do not change here.
What v1.0.0 changes for Koinoweave:

- **Import (J2b).** No registered code is added and `report_version` stays `"1"`. No
  expectation of the 897 old main vectors or of the 202 frozen vectors changes; 42 main
  vectors are added (939). Of the container vectors 41 are new (685 to 726): 11 are `valid`
  (8 grant, 3 integrity-level), 28 `invalid`, 2 `unverifiable`. No old container vector
  changes its verdict. The import decision on all 726 container vectors accepts exactly the
  136 H1-valid ones (125 + the 11 new) and leaves the same six cases pending
  (`tests/vectors.rs`); the Python and Rust verifiers agree on all 726 verdicts.
- **P4 (section 5.5.4, 6.4).** A rotation successor that may revoke a grant is any key
  reachable through 1 to 8 valid explicit rotations. It can change the verdict of a
  revocation or a grant that depends on a rotation chain of two or more steps; the eight new
  `grant/revocation-successor-*` and `grant/sub-grant-scope-*` vectors that are `valid` pin
  it. P5, P9 and P12 (chain-code precedence, exact `scope` comparison, actor classes of
  delegated granters) are normative as the verifiers already behaved; they affect the
  derivation checks only through the H1 verdict.
- **P6, renewal chain (section 11.3, 12.2, 12.4, 14.6).** The Rust verifier now verifies and
  reports `container.timestamps[]` in chain order (it used the array order). Koinoweave
  imports without TSA trust anchors and exports L0 containers without timestamps, so the
  shipped samples are not affected; a stored report of a container with renewal receipts of
  different digit counts could differ after the upgrade.
- **V1/H (section 0.2).** The records of a container's verification context are the
  `records/<64 hex>.json` files within `MAX_RECORD_BYTES` that parse as canonical JSON
  objects, listed or not. Both verifiers already behaved so; seven container vectors pin it.
- **P7 (vectors target exit 2), the Python integer guard, the runner checks and the
  tooling changes** concern the command-line `vectors` target, not the library used here.
- **Export (J1a).** Nothing in the exporter changes. J1 and J2 samples give byte-identical
  reports (apart from `verifier`) under the Rust command line and the Python verifier at
  both pins, 28 sample / keyset / `--previous` combinations (see
  `fixtures/weave-record/j1/expected.md` and `j2/expected.md`, whose verifier lines now name
  `0a417e3`).
- **Stored imports and `kw weave verify`.** The report carries `verifier.version`, which is
  the crate version: `0.1.0` at `61244db`, `1.0.0` at `0a417e3`. `kw weave verify` compares
  the stored report byte for byte, so an import stored by a binary built at `61244db`
  answers `KWW-2014` (not reproduced; stored bytes match, report differs) under a binary
  built at `0a417e3`. The three J2 imports were checked: the stored reports differ from the
  fresh ones in that one field and nowhere else. An import made by the new binary
  reproduces. There is no tolerance for the field and no re-verification migration;
  neither is added by the pin change.
- **dalek.** `curve25519-dalek` is 5.1.0 in `Cargo.lock` (RUSTSEC-2026-0620 is gone);
  `ed25519-dalek` stays 3.0. The workspace `rust-version` is 1.89, above the 1.88 that
  `hyphaweave-verify` declares.
