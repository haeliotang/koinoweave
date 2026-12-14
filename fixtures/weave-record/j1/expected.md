# Expected J1a verification results (revision 3)

Verifiers (re-checked 2026-12-14 at Hyphaweave `7353a1fa3a38a01b28ea92abecd0821ce3043679`, v1.0.2, the current verifier release of specification version 1.0):
- Rust: `hyphaweave-verify-rs` built from Hyphaweave `7353a1f`;
- Python reference verifier at the same commit.

Both give identical reports (after normalising `verifier.name`) and identical exit codes on
every sample below.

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
- Container notices: none. Limitations include `L_PREVIOUS_CONTENT_UNVERIFIED`: the
  supplied previous container is linked by manifest digest only.
- Without `--previous` the container reports `N_PREVIOUS_SIG_UNVERIFIED`; the verdict is still
  `valid`.
- Record notices: as container-1.

## Without `--keys`

- Verdict: `unverifiable`; 2 unverifiable records (owner + device declarations),
  `E_KEY_UNTRUSTED` on both; owner also `N_SELF_ATTESTED_ROOT_KEY`.

## Specification status (2026-11-25, re-checked 2026-12-08, 2026-12-12 and 2026-12-14)

The `container-2 --previous container-1` link that Hyphaweave S1-FIX3 judged `invalid
E_MANIFEST_CHAIN` was repaired in the specification (S1-FIX4 W1). At `49dcb71`, at `0a417e3` (v1.0.0), at `7748caf` (v1.0.1) and still at `7353a1f` (v1.0.2) the pair is `valid` with
`L_PREVIOUS_CONTENT_UNVERIFIED`, as listed above. The exporter was not changed for it.

## S1 / chain-head differences

- S1 and Rust agree on all sample verdicts and codes. S1 `limitations` are `L_*`
  identifiers; old `6726dfb` prints sentences.
- Giving a chain-head container a `--previous` value:
  - old `6726dfb`: `valid`;
  - S1 and Rust: `invalid E_MANIFEST_CHAIN` (S6).

## Scope and split expectations

- `receipts` scope: two receipts, only referenced capabilities, no ledger events,
  and its own chain head (no ledger `previous/`). Event records use opaque ids and
  salted digests; receipts keep `derived_from` refs.
- `--max-records 6`: chained split containers; each validates with `--previous` to
  its predecessor.

## L9 — Controlled Provenance Disclosure (Option A)

The old absolute metric `all_event_wr_digest_hits == 0` is
**`SUPERSEDED_BY_L9_CONTROLLED_PROVENANCE`** and must not be reused as a pass
criterion. The revised acceptance metrics are:

| Metric | Required |
| --- | --- |
| `raw_koinoweave_event_id_hits` | `0` |
| `unauthorized_wr_digest_hits` | `0` |
| `unauthorized_authorization_ref_hits` | `0` |
| `allowed_derived_from_count` | `>= 0` for the general L9 invariant; every existing `derived_from` must be valid |

Only `receipts[*].refs[rel=derived_from]` may carry a salted WR event digest. The
ref's `origin`, persistent opaque WR record `id`, salted WR `digest` and optional
`kind` must all identify the **same actual source event**, not merely belong to
individually valid value sets. `kind`, when present, must be
`koinoweave.ledger-event`; extra fields are rejected. A salted digest elsewhere is
an unauthorized digest hit. The J1a fixed sample additionally asserts
`allowed_derived_from_count > 0` to cover the allowed path; that is a fixture
coverage assertion, not a general protocol requirement.

Stable-link caveat: persistent per-record salts and opaque ids intentionally remain
stable across export packages for reproducible provenance by receivers with the same
record access. That is a disclosed linkability choice, not a privacy guarantee.
Cross-package unlinkability is `NOT_ESTABLISHED` and must not be claimed. The test
`l9_controlled_provenance_metrics` covers the four-tuple check, wrong origin/kind,
cross-event id+digest splicing, raw event id in `id`, extra fields, wrong `rel`, and
non-derived digest placement.
