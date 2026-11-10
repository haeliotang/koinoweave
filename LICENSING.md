<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Licensing

Koinoweave uses layered licensing. The licence depends on what a path is for:

| Path | SPDX licence | Reason |
| --- | --- | --- |
| `crates/kw-contract/**` | `Apache-2.0` | Protocol contract types, canonicalisation, error registry and conformance tests that third parties must be able to implement independently. |
| `specs/**` | `Apache-2.0` | JSON Schemas for KW-001/KW-002/KW-003; interoperability material. |
| `fixtures/**` | `Apache-2.0` | Contract fixtures, negative/positive vectors and reconciliation examples. |
| `tools/pyvalidator/**` | `Apache-2.0` | Independent Python validator and fixture generator. |
| `apps/**`, `crates/**` except `crates/kw-contract/**` | `AGPL-3.0-or-later` | Applications, daemon, CLI, kernel, engine, transport, storage and bridges. This is the default for software that is not contract/interoperability material. |
| `scripts/**` | `AGPL-3.0-or-later` | Build, demo and operational scripts. |
| `Cargo.toml`, `Cargo.lock`, `rustfmt.toml`, `.gitignore` | `AGPL-3.0-or-later` | Build and tooling configuration for the application/runtime. |
| `docs/**`, `README.md`, `CONTRIBUTING.md`, `CLA.md`, `LICENSING.md`, `NOTICE` | `CC-BY-4.0` | Documentation, specifications prose and project notices. |
| `assets/brand/**` | `LicenseRef-Inceptless-Brand` | Project name, word mark and logo/icon assets; excluded from the open-source licence grant. |
| Third-party vendored code/assets | original licence | Any future vendored material keeps its own licence and notices. |

The SPDX headers in files and [`REUSE.toml`](REUSE.toml) are the machine-readable expression of this table. Frozen evidence packs, fixtures and protocol schemas are declared through `REUSE.toml` rather than edited.

## Dual licensing

AGPL-3.0-or-later is the open-source licence for the application and runtime. Inceptless may also offer the project under other terms, including a commercial licence. If you need terms other than AGPL-3.0-or-later, write to **support@inceptless.com**.

This is not a promise that a commercial licence will be granted; it records the contact route for a separate agreement.

## Brand assets

`assets/brand/**` is licensed under `LicenseRef-Inceptless-Brand` (see
[`LICENSES/LicenseRef-Inceptless-Brand.txt`](LICENSES/LicenseRef-Inceptless-Brand.txt)).
The name and marks may be used to refer to this project, but may not imply official
status, certification, endorsement or authorship by Inceptless without written permission.
Questions: support@inceptless.com.


## Contributions

Contributions require the Inceptless Contributor License Agreement in [`CLA.md`](CLA.md).
The CLA is currently a draft for legal review; until version 1.0 is in force, external
contributions are not merged. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Evidence records and licence headers

1. Evidence records are only promised to verify at their own immutable evidence-revision tags.
   See [`docs/acceptance/records/README.md`](docs/acceptance/records/README.md) and
   [`docs/acceptance/G2A-T01-reproduction-kit.md`](docs/acceptance/G2A-T01-reproduction-kit.md).
2. This licensing change happened after those tags. It does not modify or re-tag any evidence
   record; tag trees remain byte-identical.
3. Verification at the evidence tags remains green. The commands are recorded in the acceptance
   report for this branch.
4. A working-tree mismatch on `main` is not evidence tampering: `Cargo.lock` and `Cargo.toml`
   already differed from the older G0/G1 record after commit `49d1d28` (the G2A read-only FFI
   boundary), before this licence work. Working-tree verification is not an invariant of the
   repository; tag-bound verification is.

No evidence record, manifest, log, tag or frozen protocol byte was edited by this licensing
change.

## Licence history

| Version / tag | Licence at that revision | Notes |
| --- | --- | --- |
| `v0.1.0-rc.1` (`e29502c`) | Root `LICENSE`: MIT; `Cargo.toml`: `MIT OR Apache-2.0` | Never publicly distributed. The two statements were inconsistent and are recorded here rather than rewritten. |
| `v0.1.0-rc.2` (`b493413`) | Root `LICENSE`: MIT; `Cargo.toml`: `MIT OR Apache-2.0` | Never publicly distributed; A1 candidate. |
| `evidence-G0-G1-2026-11-07*` tags | Same MIT/`MIT OR Apache-2.0` state as their candidate | Evidence tags are immutable and are not retroactively relicensed. |
| `license/agpl-split` and later | Layered licensing as above | From this branch onward. Tags and commits before it keep their original licence. |

Because no version was publicly distributed, no previously released artefact is being
relicensed; this table preserves the historical facts for auditability.

## `kw-transport` note

`kw-transport` is currently `AGPL-3.0-or-later`. A future Hyphaweave common substrate (draft)
may extract KW-003 transport as an Apache-2.0 component, but that has not been decided. Inceptless
is currently the sole copyright holder, so any future relicensing would be a separate decision.

## Third-party dependencies

Third-party Rust crates keep their own licences. Run the in-repository checks:

```bash
cargo deny check licenses
python3 scripts/check_apache_component_licenses.py
```

`deny.toml` is the application-level allowlist. The second command checks the dependency closure
of the Apache-2.0 `kw-contract` component against a stricter permissive-only allowlist, so a
closed-source product can still implement the contract. No dependency is vendored or relicensed
by this repository.
