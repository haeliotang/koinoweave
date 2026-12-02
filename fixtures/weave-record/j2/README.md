# J2 samples: received Axioweave grants and Koinoweave exports that cite them

All data here is synthetic. Every key is a public test key whose seed is the SHA-256 of a
public label (listed in `expected.md`); no private key, seed file or personal data is present.
Test material is Apache-2.0 (see `REUSE.toml`).

- `received/`: the J2a containers from Axioweave, copied unchanged (provenance and per-file
  sha256 in `SOURCE.md`). `received/keyset/owner-declaration.json` is the Axioweave
  organization declaration.
- `koinoweave-keyset/`: the Koinoweave organization owner declaration (test owner key).
- `export-carry/`: a ledger export of the run below with `--carry-received`; it carries the
  received grant-2 and the human declaration of its signer verbatim.
- `export-plain/`: the same state exported without `--carry-received`.
- `expected.md`: both verifiers' results under three keysets, the reference states and the
  grant byte identity.

## How they are made

`crates/kw-weave-intake/tests/fixtures.rs` builds them in one run: it imports the three
received containers at `2026-11-25T00:00:00Z` (fixed clock), creates the owner and the issuer
(test seeds), derives KW-001 from grant-2 and exports twice. The test regenerates all three
directories and compares them byte for byte with this copy:

```bash
cargo test -p kw-weave-intake --test fixtures
# rewrite (after deleting the three directories):
KW_J2_WRITE_FIXTURES=1 cargo test -p kw-weave-intake --test fixtures
```

What a normal run draws at random is pinned in that test only, through public APIs: the
device identity (seeded from a public label), the device declaration id, and the export salts
and opaque ids (derived from their record keys). `kw` itself never does this.

The same flow through the `kw` binary:

```bash
kw init
kw weave keyset add fixtures/weave-record/j2/received/keyset/owner-declaration.json
kw weave import fixtures/weave-record/j2/received/container-1   # then container-2, container-3
kw weave owner init --out <owner-dir>
kw weave owner cosign --owner-dir <owner-dir>
kw weave issuer init --issuer-id kw-weave-issuer --out <issuer.key> [--adopt]
kw weave owner cosign-program --owner-dir <owner-dir> \
  --declaration <issuer.key>.declaration.json --out <cosigned.json>
kw weave issuer ingest <cosigned.json>
kw weave grant derive --grant sha256:743fc9c53d594dbe52b6622c95e55b0824f1cfd5b7ddc04c7b58c1517d3dec17 \
  --issuer-key <issuer.key> --out <kw001.json>
kw weave export --out <dir> --carry-received
```
