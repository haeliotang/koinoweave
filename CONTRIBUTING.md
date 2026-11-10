<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Contributing to Koinoweave

Koinoweave is currently maintained by Inceptless. Contributions are welcome, but they
are gated on the Inceptless Contributor License Agreement (CLA).

## Contributor License Agreement

Every contributor must sign the Inceptless CLA in [`CLA.md`](CLA.md) before a contribution
can be merged. The CLA is a draft for legal review; its signing tool link will be added by
the maintainer.

**Until CLA version 1.0 is in force, external contributions are not merged.**
`TODO(maintainer)`: install the CLA signing tool and link it here.

The project no longer uses a Developer Certificate of Origin (DCO) and does not require
`git commit -s`. Do not add sign-off lines as a substitute for the CLA.

## Development checks

Run the checks that apply to the area you change:

```bash
cargo build -p kw-cli -p koinod
cargo test --workspace
cargo test -p kw-kernel --test faults -- --nocapture
cargo test -p kw-contract --test fixtures -- --nocapture
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
./scripts/demo_offline_handoff.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Do not modify frozen evidence records, fixtures, protocol schemas or archived review/adoption
records. If a change needs an evidence update, open a separate proposal; do not edit the old
record in place.

## Licence headers

New editable source files need the two-line SPDX header for their layer:

<!-- REUSE-IgnoreStart -->
```text
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: <AGPL-3.0-or-later | Apache-2.0 | CC-BY-4.0>
```
<!-- REUSE-IgnoreEnd -->

Use the comment syntax of the language. JSON, binary, generated and frozen files are declared
in `REUSE.toml` instead. See [`LICENSING.md`](LICENSING.md) for the path-to-licence map.

## Pull requests

Open a pull request against `main` with a clear description of the change and the checks you
ran. The PR template includes the CLA acknowledgement. Do not include secrets, private keys or
unredacted personal data in a contribution.
