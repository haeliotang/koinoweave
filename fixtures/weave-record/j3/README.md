# J3 samples: the weave boundary of generation 0.2

TEST ONLY. All data here is synthetic and only public files are present: no private key, seed file
or personal data. Test material is Apache-2.0 (see `REUSE.toml`).

They replace the exports of `j2` as samples of what the current code writes; `j2` stays unchanged
as history, and `j2/received` is the input here too. New in 0.2 (`docs/adr/0011-weave-boundary-for-generation-0.2.md`,
`docs/protocols/interop-key-binding-0.2.md`): the binding sidecar beside each container, and a
derived KW-001 0.2 capability with `assurance: CLASSICAL_ONLY` from an issuer identity.

- `koinoweave-keyset/`: the Koinoweave organization owner declaration (test owner key of j2).
- `issuer-identity.json`: the public records of the issuer identity (`kw-identity-records/1`).
- `capability-grant-2.json`: the capability that `kw weave grant derive` made from grant-2.
- `export-carry/`: a ledger export with `--carry-received`: it carries the received grant-2 and the
  human declaration of its signer verbatim.
- `export-plain/`: the same state exported without `--carry-received`.
- `*.koinoweave-interop-binding.json`: the sidecar of each container. It is not part of it.
- `expected.md`: the results to expect.

## How they are made

`crates/kw-weave-intake/tests/fixtures.rs` makes them through the library at the fixed time
`2026-11-25T00:00:00Z`. The owner key and the issuer's weave-record key are the public test keys of
j2 (the issuer one has to be: grant-2 names it as its grantee). The identities of the device and of
the issuer, the device's weave-record key, the salts and the opaque ids are random, their secret
keys were never written anywhere but to a temporary directory, and composite signatures are
hedged. So these files cannot be made again byte for byte. The test checks the same properties
of this copy and of samples it makes anew:

```bash
cargo test -p kw-weave-intake --test fixtures
# write new ones, after deleting everything here but README.md and expected.md:
KW_J3_WRITE_FIXTURES=1 cargo test -p kw-weave-intake --test fixtures j3_samples_made_now
# then put the new ids and digests into expected.md
```
