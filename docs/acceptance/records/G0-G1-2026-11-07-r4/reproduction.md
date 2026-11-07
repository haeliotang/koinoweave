# Reproduction instructions

This package was generated from the clean evidence revision `b493413161f03021eca777b151f663cd572c97df` with the candidate product
commit `b493413161f03021eca777b151f663cd572c97df`. Commands and raw output are recorded under `logs/` and summarised in
`candidate.json`.

```bash
git fetch --tags
# Check out the commit that contains this record directory (tagged
# evidence-G0-G1-2026-11-07 when published). The evidence itself was generated at
# evidence revision b493413161f03021eca777b151f663cd572c97df.
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07

cargo test --workspace
cargo test -p kw-kernel --test faults -- --nocapture
cargo test -p kw-contract --test fixtures -- --nocapture
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
./scripts/demo_offline_handoff.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Environment recorded at generation: `macOS-27.0.1-arm64-arm-64bit-Mach-O`, Rust `rustc 1.94.0 (4a4ef493e 2026-03-02) (Homebrew)`,
Python `3.14.0`, `Cargo.lock` SHA-256 `1cb6d82cfa82dba3d2cd92a9d8280b8b901efba1af8a8ae94a3759f60ef9cede`.

If your build environment requires a writable Cargo home (for example a restricted sandbox), set
`CARGO_HOME` before running; record that value in your independent reproduction notes. This
record captured `CARGO_HOME=/tmp/kw-adversarial-cargo-home`.

An independent reproduction must save its own raw logs, exit codes, environment and reviewer
statement in a **new** record. Do not overwrite or upgrade this record to `GRANTED`.
