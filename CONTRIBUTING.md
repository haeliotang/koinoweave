<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Contributing to Koinoweave

Report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md).

Koinoweave is currently maintained by Inceptless. Contributions are welcome, but they
are gated on the Inceptless Contributor License Agreement (CLA).

## Contributor License Agreement

Every contributor must sign the Inceptless CLA in [`CLA.md`](CLA.md) before a contribution
can be merged. Signing is handled at
<https://cla-assistant.io/haeliotang/koinoweave>.

The maintainer confirms the signature before merging; there is no automated `license/cla` check at present.

The project no longer uses a Developer Certificate of Origin (DCO) and does not require
`git commit -s`. Do not add sign-off lines as a substitute for the CLA.

## Development checks

`scripts/run_checks.sh` runs every check, or only those you name:

```bash
scripts/run_checks.sh --list
scripts/run_checks.sh fmt clippy test
scripts/run_checks.sh
```

Each check ends as PASS, FAIL or NOT RUN. A missing tool is NOT RUN, and the result is then not
green unless you say so with `--allow-not-run GATE`. The script installs nothing. It needs Rust
1.94.0, Python 3.11 or later and, for single checks, `cargo-deny` 0.20.2, `gitleaks` 8.30.1, `reuse`
5.0.2, Rust 1.89.0 and the Android NDK 26.3.11579264.

The Python validators need hash-locked packages, in an environment outside the repository
(Python 3.12 or later):

```bash
python3 -m venv VENV
VENV/bin/python -m pip install --require-hashes --only-binary :all: -r tools/pyvalidator_v2/requirements.txt
KW_PYTHON=VENV/bin/python scripts/run_checks.sh validator-0.1 validator-0.2 validator-0.2-tests vectors-0.2
```

Common single commands:

```bash
cargo build -p kw-cli -p koinod
cargo test --workspace
cargo test -p kw-kernel --test faults
cargo test -p kw-contract --test contract          # includes the 0.2 fixture corpus
cargo test -p kw-cli -p kw-bridge-weave -p kw-weave-intake --features kw-cli/test-hooks
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
./scripts/demo_offline_handoff.sh                  # after the build
```

The [`ci` workflow](.github/workflows/ci.yml) runs the same script on every pull request and on
`main`. A green run is not an independent review or a gate record.

### Dependencies and cryptography

- Only `kw-crypto` uses cryptographic libraries and the system's random source. `sha2` for digests
  of public data is one exception. The other is the external verifier `hyphaweave-verify` in
  `kw-weave-intake`: pinned to a commit, it brings `curve25519-dalek`, `ml-dsa`, `slh-dsa`, `p256`, `p384` and `rsa`, and
  it only verifies.
- [`security/CRYPTO-INVENTORY.json`](security/CRYPTO-INVENTORY.json) lists every algorithm, key,
  format and cryptographic package. A change of `Cargo.lock` fails `crypto-inventory` until the
  package is entered there: as a component if it is cryptographic, else as `koinoweave:not-crypto`.
- After a change of the policy table in `kw-crypto`, run
  `cargo run -p kw-crypto --example write_policy` and update the inventory.
- `no-test-hooks` proves, with a positive control, that no production dependency tree enables a
  `test-hooks` feature.

- `frozen-corpora` compares the frozen files with two manifests in `security/`: fixtures of 0.1 and
  weave samples, and the documents, records, schemas and the 0.2 corpus. The digests of the
  manifests are pinned in the script and in the workflow. Whoever may change all of them in one
  commit can still get past it, so a change there needs a second person.
- `test`, `test-hooks` and `weave-vectors` also count: too few passed tests, a required test that did
  not run or an unexpected ignored test is a failure (`scripts/check_test_run.py`). When you add
  tests, raise the minimum there.
- `gate-controls` and `crypto-inventory-controls` plant violations in a copy and expect the checks to
  find them. A new rule in a check needs such a control.
- `links` checks that files, headings and paths named in the documentation exist.
- What the checks cannot find is in [`security/RESIDUAL-RISKS.md`](security/RESIDUAL-RISKS.md).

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
