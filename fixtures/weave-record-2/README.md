# Samples of `weave-record/2`

Test data only. The keys were made for these files and thrown away.

| File | Content |
| --- | --- |
| `received/` | a container as another project would send it: two identity logs, a handoff decision and a grant |
| `exported/` | `kw weave2 export --carry-received` of a device that derived from that grant |
| `capability.json` | the KW-001 capability that was derived |
| `policy.json` | a `weave-policy/1` file that trusts the three identities |

`cargo test -p kw-weave-intake --test v2_samples` imports both. They can be checked without Koinoweave by the
verifiers of Hyphaweave 2.0.0:

```
hyphaweave-verify container received --policy policy.json
hyphaweave-verify container exported --policy policy.json
```

The sender in `received/` was made by the tests of this repository. It is not a product of Axioweave.
