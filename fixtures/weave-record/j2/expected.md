# Expected J2 verification results

Verifiers: Hyphaweave `7353a1fa3a38a01b28ea92abecd0821ce3043679` (v1.0.2), both the Rust command line
(`hyphaweave-verify-rs`, built from `verifiers/rust` at that commit) and the Python reference
verifier at the same commit. On every sample and keyset below the two give the same exit
code and byte-identical reports once `verifier` is removed.

```bash
hyphaweave-verify container fixtures/weave-record/j2/export-carry --keys <keyset dir>
hyphaweave-verify container fixtures/weave-record/j2/export-plain --keys <keyset dir>
```

Keysets: **{KW}** = `koinoweave-keyset/`; **{KW, AW}** = that file plus
`received/keyset/owner-declaration.json`; **none** = an empty `--keys` directory.

## Keys (all public test keys)

Each seed is the SHA-256 of its label.

| Key | Label | Key id |
|---|---|---|
| KW organization owner | `koinoweave j2 test organization owner key - public, test only` | `ed25519:d2a524b41cf6094a59c9c874a9dde1d4` |
| KW device | `koinoweave j2 test device key - public, test only` | `ed25519:95ac97e0ce5f41cf130a5c7293821f0f` |
| KW capability issuer (`program`) | `koinoweave j2 test capability issuer key - public, test only` | `ed25519:517a91b1c1004142d347456628b3d83a` |
| AW organization, node-1, admin-1, admin-2 | the J2a labels (`axioweave j2 test ... - public, test only`) | see the J2a `expected.md` |

## export-carry (`--carry-received`, ledger scope)

- `manifest_digest`: `sha256:e1e284ee8f616a82fb75cbef44d3ef4039d13401ba28cadb84ecef22cb1a9b57`;
  no previous manifest; L0.
- 10 records: the device, owner and issuer declarations, the derived capability, four ledger
  events, and the two carried originals (grant-2 and the admin-1 human declaration).

| Keyset | Exit | Verdict | `derived_from` state |
|---|---|---|---|
| {KW, AW} | 0 | `valid` | `found` |
| {KW} | 1 | `unverifiable` | `unverifiable` |
| none | 1 | `unverifiable` | `unverifiable` |

No record is `invalid` under any keyset. Per-record errors and notices (identical in both
verifiers):

| Record | {KW, AW} | {KW} | none |
|---|---|---|---|
| device declaration | valid, `N_NO_HUMAN_SIGNATURE` | valid, `N_NO_HUMAN_SIGNATURE` | unverifiable `E_KEY_UNTRUSTED` |
| owner declaration | valid, `N_NO_HUMAN_SIGNATURE` | valid, `N_NO_HUMAN_SIGNATURE` | unverifiable `E_KEY_UNTRUSTED`, `N_SELF_ATTESTED_ROOT_KEY` |
| issuer declaration | valid, `N_NO_HUMAN_SIGNATURE` | valid, `N_NO_HUMAN_SIGNATURE` | unverifiable `E_KEY_UNTRUSTED` |
| capability `66d2d3b9-b87b-4191-a666-d359083ffd04` | valid, `N_KIND_UNKNOWN_OPAQUE` | valid, `N_KIND_UNKNOWN_OPAQUE`, `N_LABEL_PROPAGATION_UNCHECKED`, `N_REF_UNVERIFIABLE` | as {KW} |
| ledger events (4) | valid, `N_KIND_UNKNOWN_OPAQUE` | as {KW, AW} | as {KW, AW} |
| carried grant-2 | valid, `N_KEY_TOFU` | unverifiable `E_KEY_UNKNOWN`, `N_KEY_UNDECLARED` | as {KW} |
| carried admin-1 declaration | valid | unverifiable `E_KEY_UNKNOWN`, `N_KEY_UNDECLARED` | as {KW} |

Container errors and notices: none. Limitations with {KW, AW}: `L_KEY_TRUST_TOFU`,
`L_LABELS_ARE_CLAIMS`, `L_OFFLINE_CONTEXT`, `L_UNKNOWN_KIND_OPAQUE`.

The receiver needs the Axioweave organization key as well: with {KW} only, the carried
records cannot be traced to a trusted root, so the container is `unverifiable` (never
`invalid`). This is why `kw weave export --carry-received` says so in its help.

This sample is made through the library API with pinned randomness (README, "Library samples
and the CLI sample"). The `kw`-made comparison `cli/export-carry/` carries the same two
originals byte for byte and gets the same verdicts with its own owner declaration in place of
{KW}; its other bytes, its 9 records (no time-anchor event) and its `QUARANTINED` admission
differ.

## export-plain (no carrying, ledger scope)

- `manifest_digest`: `sha256:e3c8341a91f21bc8713fbdd9a7ac5a831d55b88516843411ad7caf94bd999fec`;
  no previous manifest; L0.
- 8 records: as export-carry without the two carried originals.

| Keyset | Exit | Verdict | `derived_from` state |
|---|---|---|---|
| {KW} | 0 | `valid` | `missing` |
| {KW, AW} | 0 | `valid` | `missing` |
| none | 1 | `unverifiable` | `missing` |

The capability record reports `N_KIND_UNKNOWN_OPAQUE`, `N_LABEL_PROPAGATION_UNCHECKED` and
`N_REF_MISSING` under every keyset. Its one reference names exactly the J2a grant-2:
origin `axioweave` / `ed25519:fd07808ebcf8b54cefafd4256553ee2c`, id
`grant-bf47e223436c2b5bfac6ed108e71dab3`, digest
`sha256:743fc9c53d594dbe52b6622c95e55b0824f1cfd5b7ddc04c7b58c1517d3dec17`. Other records as
in export-carry (with no keyset: the three declarations are `E_KEY_UNTRUSTED`).

## grant-2 bytes

The same file, sha256 `7a73934f84a4d19740f56f4ec06671b83553d9c108dc1fd5cc521a236a2dcc79`, in
all three places: `received/container-2/records/743fc9c5….json` (and `container-3`), the
original stored by Koinoweave on import, and `export-carry/records/743fc9c5….json`.

## Pending-trust demonstration

With an empty Koinoweave keyset, `kw weave import received/container-1` goes to pending trust
(exit 3). The simulated re-verification adds the container's own two root declarations:
organization `ed25519:ca4f5b8914429b7e2063014b3df5143e` and human
`ed25519:ab17c0e3090e0934ca8565e04c5bad35`. After `kw weave keyset add
received/keyset/owner-declaration.json`, `kw weave pending promote` accepts it, and
`container-2` and `container-3` are then accepted in order.
