# Expected J1a verification results

Verifier: Hyphaweave reference verifier at `6726dfb` (Python) and Rust verifier at
`h1/rust-verifier` `7ba8886`; both produce the same verdicts and codes below.

```bash
hyphaweave-verify container fixtures/weave-record/j1/container-1 \
  --keys fixtures/weave-record/j1/keyset
hyphaweave-verify container fixtures/weave-record/j1/container-2 \
  --keys fixtures/weave-record/j1/keyset --previous fixtures/weave-record/j1/container-1
```

## container-1

- Verdict: `valid`; `level_claimed`/`level_verified`: `L0`
- Records: 13 valid, 0 invalid, 0 unverifiable
- `manifest_digest`: `sha256:f10964eca11c60bb28b9e898c4cde76ba6ff388e064c1fb1f05f8ec7d3700d7e`
- `previous_manifest_digest`: `null`
- Container notices: none
- Record notices: 11 project records `N_KIND_UNKNOWN_OPAQUE`; 2 key declarations
  `N_NO_HUMAN_SIGNATURE`.

## container-2

- Verdict: `valid`; `level_claimed`/`level_verified`: `L0`
- Records: 16 valid, 0 invalid, 0 unverifiable
- `manifest_digest`: `sha256:54b15aa232ef4eb51cdf06335d28332e5030528404904a3784a8947914a1d321`
- `previous_manifest_digest`: container-1 manifest digest
- Container notices: `N_PREVIOUS_SIG_UNVERIFIED` (the previous manifest is carried but
  its signature is not separately supplied/verified by this invocation; not an error)
- Record notices: 14 project records `N_KIND_UNKNOWN_OPAQUE`; 2 key declarations
  `N_NO_HUMAN_SIGNATURE`.

## Without `--keys`

- Verdict: `unverifiable`; records: 14 valid, 2 unverifiable (for container-2)
- Owner declaration: `E_KEY_UNTRUSTED` + `N_SELF_ATTESTED_ROOT_KEY`
- Device declaration: `E_KEY_UNTRUSTED`
- This proves the container does not self-authenticate; the local keyset is the trust root.

## S1 specification (2026-11-11 revision)

The same containers were checked with the S1 Python verifier
(`~/.claude/plans/tools/hyphaweave-verify-s1/`, non-editable from
`hyphaweave-s1` `s1/spec-revision`). Results match the Rust verifier: both samples
are `valid` at L0; without `--keys` they are `unverifiable` with two
`E_KEY_UNTRUSTED`; container-2 still has `N_PREVIOUS_SIG_UNVERIFIED`.

In S1, `limitations` entries are `L_*` identifiers rather than sentences; the old
`6726dfb` Python reports sentences, so compare verdicts/codes first and treat
`limitations` text as version-specific.

S6 behavior: giving a chain-head container a `--previous` value is
`E_MANIFEST_CHAIN` under S1 and Rust. The old `6726dfb` Python accepts it, which is
the known S6 difference, not a J1a regression.

## Scope and split samples

- `receipts` scope: 2 receipts, 2 referenced capabilities, no ledger events, no
  `previous/` manifest from the ledger chain; the unreferenced `AW/R/3` id, digest
  and ticket_ref scan to zero hits.
- Split chain (`--max-records 6`): four chained containers, each independently
  `valid` with `--previous` to its predecessor; the last has 4 records.
