# Expected J1a verification results (revision 3)

Verifiers:
- S1 Python: `~/.claude/plans/tools/hyphaweave-verify-s1/` (non-editable, `s1/spec-revision`);
- Rust: `h1/rust-verifier` `7ba8886`;
- old Python: `~/.claude/plans/tools/hyphaweave-verify-6726dfb/`.

```bash
hyphaweave-verify container fixtures/weave-record/j1/container-1 \
  --keys fixtures/weave-record/j1/keyset
hyphaweave-verify container fixtures/weave-record/j1/container-2 \
  --keys fixtures/weave-record/j1/keyset --previous fixtures/weave-record/j1/container-1
```

## container-1

- Verdict: `valid`; `level_claimed`/`level_verified`: `L0`
- Records: 19 valid, 0 invalid, 0 unverifiable
- `manifest_digest`: `sha256:bd6785fe58b486e0c93e9cd883c50f4d9cccd440ac0d9a4ad000be201326bd4b`
- `previous_manifest_digest`: `null`
- Container notices: none
- Record notices: `N_KIND_UNKNOWN_OPAQUE` on project records; `N_NO_HUMAN_SIGNATURE`
  on the two key declarations.

## container-2

- Verdict: `valid`; L0
- Records: 22 valid, 0 invalid, 0 unverifiable
- `manifest_digest`: `sha256:d514554910cf3be1a0224079af2c35eacf9ff467acb437efc96da6c7df5c3611`
- `previous_manifest_digest`: container-1 manifest digest
- Container notices: `N_PREVIOUS_SIG_UNVERIFIED`
- Record notices: as container-1.

## Without `--keys`

- Verdict: `unverifiable`; 2 unverifiable records (owner + device declarations),
  `E_KEY_UNTRUSTED` on both; owner also `N_SELF_ATTESTED_ROOT_KEY`.

## S1 / chain-head differences

- S1 and Rust agree on all sample verdicts and codes. S1 `limitations` are `L_*`
  identifiers; old `6726dfb` prints sentences.
- Giving a chain-head container a `--previous` value:
  - old `6726dfb`: `valid`;
  - S1 and Rust: `invalid E_MANIFEST_CHAIN` (S6).

## Scope and split expectations

- `receipts` scope: two receipts, only referenced capabilities, no ledger events,
  and its own chain head (no ledger `previous/`). Unreferenced capability ids,
  digests and ticket refs scan to zero; KW `event_id` values scan to zero. Event
  records use opaque ids and salted digests; receipts keep `derived_from` refs.
- `--max-records 6`: chained split containers; each validates with `--previous` to
  its predecessor.
