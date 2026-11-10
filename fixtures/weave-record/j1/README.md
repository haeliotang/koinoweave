# J1a sample containers

Two L0 `weave-record/1` containers exported from one Koinoweave demonstration device, with
a second-export manifest chain. `keyset/owner-declaration.json` is the public owner
declaration to pass to the verifier as `--keys`.

The containers include the owner declaration as a resolvable trust material record and the
device declaration with the owner co-signature. Project kinds are intentionally unregistered:
`koinoweave.receipt`, `koinoweave.capability` and `koinoweave.ledger-event` are opaque to
the Hyphaweave H0 verifier; the expected `N_KIND_UNKNOWN_OPAQUE` notices are listed in
`expected.md`.

No private key, seed, or real personal data is present. Test material is Apache-2.0.
