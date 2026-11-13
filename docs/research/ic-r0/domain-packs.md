<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Domain Pack adapter (research)

**Status:** `EXPERIMENTAL_NON_NORMATIVE / SIMULATION_ONLY`.

This is a research adapter, not an Axioweave integration and not a production
governance API. It routes a closed set of simulation commands to two domain packs.
It cannot sign a capability, write a Koinoweave database, or create an authorization
that a runtime could execute.

## Packs

| Pack | Operations | Responsibility |
| --- | --- | --- |
| `DP-COMMONS` | `borrow`, `return_tool`, `grant`, `revoke`, `dissolve`, `fission` | Resources, authorities, commitments, allocation and dissolution |
| `DP-DIGNITY` | `invite`, `consent`, `exit_member`, `dispute`, `resolve_dispute`, `rewrite_dispute` | Membership consent, exit, dissent and dispute history |

The split is a research boundary: commons operations must not silently become a
consent or exit operation, and dignity operations must not move a resource.

## Adapter contract

```text
dispatch({op, actor, ...}) ->
  {status: SIMULATED, operation, packs}
  {status: REJECTED, code, detail, packs}
  {status: REJECTED_DOMAIN_PACK, code: UNSUPPORTED_DOMAIN_PACK|UNSUPPORTED_INVARIANT}
```

- Unknown operations are rejected, never silently passed through.
- Pack validation failure returns `UNSUPPORTED_INVARIANT`.
- Core `Institution` rejections preserve stable codes.
- `snapshot()` returns a `SIMULATION_ONLY` projection, not a signed record.

A separate C1 conformance document and full B2 loop are in
[domain-pack-contract.md](domain-pack-contract.md).

## Non-claims

- This is not C1 “real cross-project integration”.
- The packs do not use W3C Verifiable Credentials, Koinoweave capabilities, or any
  real identity system.
- The pack boundary is a design hypothesis; it has not been validated by external
  implementers.
