# Expected J3 results

Verifier: Hyphaweave `7353a1fa3a38a01b28ea92abecd0821ce3043679` (v1.0.2), the embedded Rust library and
the Python reference verifier at the same commit; both give these verdicts.

Keysets: **{KW}** = `koinoweave-keyset/`; **{KW, AW}** = that file plus
`../j2/received/keyset/owner-declaration.json`; **none** = an empty `--keys` directory.

## Containers

| Container | Records | {KW, AW} | {KW} | none |
|---|---|---|---|---|
| `export-carry` | 12 | `valid`, `derived_from` found | `unverifiable`, unverifiable | `unverifiable`, unverifiable |
| `export-plain` | 10 | `valid`, `derived_from` missing | `valid`, missing | `unverifiable`, missing |

Manifest digests; both are the first container of their chain, at L0:

- `export-carry`: `sha256:e260d9e1eb9a6c891a2d1871e4685c81b474ebb617f10b6f418d680465246bb7`
- `export-plain`: `sha256:9574eae8ba0b2ebba694979ec0392ee96a90c72b52802f195efbe07b2e1351ba`

`export-plain` holds the device, owner and issuer declarations, the derived capability and six
ledger events. `export-carry` holds two records more: grant-2 and the admin-1 declaration, byte for
byte as in `../j2/received/container-2/records/`.

## Bindings

| Role | weave-record key | Identity |
|---|---|---|
| `device` | `ed25519:a424f9f4eec06aa43a1f6452f671c2fc` | `kwi2-bae4a0e162fb17ab667335d4a5def8e04e5bef8802ae3012264effab517ebf4d` |
| `issuer` | `ed25519:517a91b1c1004142d347456628b3d83a` | `kwi2-f35d8d876e8108a3cbe771902cac3d8d8f5f1691cf918d6db1ffbd54a4162996` |

With its sidecar each container gives binding `ESTABLISHED` for both keys. Without it, or with any
change to it, the binding is `NOT_ESTABLISHED` and the verdict of the container stays the same.

## Capability

- `envelope_id`: `320cfea0-d183-4494-a4a8-4b34c23ef42e`, the UUIDv4 form of
  SHA-256(`koinoweave weave grant derive/2\n` || digest of grant-2 || `\n` || issuer identity id).
- A device that pins `issuer-identity.json`, accepts the issuer policy digest and classical
  provenance, and has a time anchor inside the window, gives `ADMITTED`.
