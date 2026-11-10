# Expected J1a verification results

Verifier: Hyphaweave reference verifier at `6726dfb`, invoked as:

```bash
hyphaweave-verify container fixtures/weave-record/j1/container-1 \
  --keys fixtures/weave-record/j1/keyset
hyphaweave-verify container fixtures/weave-record/j1/container-2 \
  --keys fixtures/weave-record/j1/keyset
```

## container-1

- Verdict: `valid`
- `level_claimed`: `L0`; `level_verified`: `L0`
- Record count: 11; valid: 11; invalid: 0; unverifiable: 0
- `previous_manifest_digest`: `null`
- Expected notices: `N_KIND_UNKNOWN_OPAQUE` on each `koinoweave.*` record;
  `N_NO_HUMAN_SIGNATURE` on the organization owner and device declarations (no human key
  signs these accepted key declarations).

## container-2

- Verdict: `valid`
- `level_claimed`: `L0`; `level_verified`: `L0`
- Record count: 11; valid: 11; invalid: 0; unverifiable: 0
- `previous_manifest_digest`: the `manifest_digest` of container-1
- Expected notices: same as container-1.

## Without `--keys`

- Verdict: `unverifiable`
- The owner declaration is `E_KEY_UNTRUSTED` with `N_SELF_ATTESTED_ROOT_KEY`; the device
  declaration is `E_KEY_UNTRUSTED` because its owner cannot be trusted. This proves the
  container does not self-authenticate: the verifier's local keyset is the trust root.
