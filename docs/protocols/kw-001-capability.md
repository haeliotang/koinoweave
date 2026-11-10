<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-001 Capability Envelope v0.1

Status: `[IMPLEMENTED v0.1]` types, canonical form, Ed25519 signature verification and
fixture-tested validation (`kw-contract`). `[NOT IMPLEMENTED]` real Axioweave issuance,
threshold issuer signatures, online revocation feeds and trusted time anchoring.

Schema: `specs/kw001-capability/schema.json`. Canonical form and signature coverage:
`docs/protocols/canonical-encoding.md`. Validation order: `docs/protocols/validation.md`.

## What this artifact is (and is not)

A KW-001 envelope is a **Koinoweave offline capability**: a signed statement that a named
issuer authorizes a bounded resource release (or safehouse provisioning / medical support) for
a bounded time window and quantity. The KW-AW adapter derives it from *recorded* Axioweave
authorization actions.

It is **not** an Axioweave AW-001 ticket, it does not replace Axioweave's authorization record,
and a valid signature does not prove that the remote authorization has not been suspended or
that the issuer key was not coerced. Those are governance facts that an offline device cannot
observe; the protocol records its inability to observe them (quarantine, pending review) rather
than inventing certainty.

## Fields

| Field | Type | Meaning |
| ----- | ---- | ------- |
| `protocol` | `"kw-capability"` | Protocol identifier |
| `version` | `"0.1.<n>"` | Envelope generation; `0.1.*` accepted by v0.1 validators |
| `envelope_id` | UUID v4 | Local identity, used for replay detection |
| `source.system` | `axioweave` \| `authorized-local-issuer` \| `test` | Producer claim about the upstream source; not trusted by itself |
| `source.contract_version` | string | Upstream contract version claimed by the producer |
| `source.record_digest` | `sha256:` | Digest of the upstream record the envelope was derived from |
| `authority.issuer_id` | id | Issuing institution/person identifier |
| `authority.key_id` | id | Key used to verify the envelope signature |
| `authority.policy_digest` | `sha256:` | Digest of the policy bundle in force at issuance; must be accepted by local trust policy |
| `authority.authorization_digest` | `sha256:` | Digest of the underlying authorization body |
| `capability.ticket_ref` | string | Opaque upstream ticket reference (not interpreted) |
| `capability.action` | enum | `RELEASE_RESOURCE`, `PROVISION_SAFEHOUSE`, `DEPLOY_MEDICAL_SUPPORT` |
| `capability.resource_class` | enum | `FOOD`, `WATER`, `MEDICAL`, `SHELTER`, `COMMUNICATIONS`, `OTHER` |
| `capability.unit` | enum | `RATION`, `LITER`, `DOSE`, `BED_NIGHT`, `UNIT` |
| `capability.maximum_quantity` | integer 1..=1e9 | Hard upper bound; per-execution quantity must be ≤ remaining |
| `constraints.not_before` | RFC 3339 UTC | Validity start |
| `constraints.expires_at` | RFC 3339 UTC | Validity end |
| `constraints.maximum_offline_uses` | integer 1..=1e6 | Maximum local execution receipts on one device |
| `constraints.minimum_witnesses` | integer 0..=10, optional | Witness policy; absent = 0 |
| `constraints.allow_pending_review` | bool, optional | Whether a receipt below the witness minimum may be recorded as `PENDING_REVIEW`; absent = `true` |
| `constraints.time_policy` | `STRICT` \| `ALLOW_DEGRADED`, optional | Boundary-time policy; absent = `STRICT` |
| `signature.algorithm` | `"Ed25519"` | Signature algorithm |
| `signature.value` | Base64(64 bytes) | Signature over the canonical payload excluding `signature.value` |

Unknown fields are rejected. All sizes are enforced; see the schema.

## Signature coverage

`capability_signing_payload = KW-CJ(envelope with signature.value removed)`

Everything else is covered, including `envelope_id`, source references, authority identifiers,
policy digest, quantity bounds and all constraints. The capability digest referenced by
receipts is the digest of the **complete** canonical envelope (signature included), so receipts
commit to the exact authorization bytes.

Verification can only prove: "the holder of `authority.key_id` signed this statement". The
binding `authority.key_id → issuer_id → policy acceptance` is made by the kernel's local trust
record, not by the signature.

## Kernel-side admission (beyond cryptographic validation)

`kw-kernel` applies the following local decisions after `kw_contract::parse_capability`:

1. **Trust record** — is `authority.key_id` known, bound to `authority.issuer_id`, not
   revoked, and inside the trust record's own validity window? (`KW-1207`, `KW-1210`,
   `KW-1211`)
2. **Policy acceptance** — is `authority.policy_digest` accepted by the local trust record for
   this issuer? (`KW-1208`)
3. **Time confidence** — using the device's trusted-time interval:
   - fully inside `[not_before, expires_at]` → admitted;
   - fully outside → `KW-1101` / `KW-1102`;
   - boundary overlaps the uncertainty interval → depending on `time_policy`:
     `STRICT` quarantines (`KW-1104`), `ALLOW_DEGRADED` may admit with recorded `DEGRADED`
     confidence and reduced scope;
   - no trusted anchor → `KW-1103`, unless the operation is classified low-risk by local policy.
4. **Replay** — `envelope_id`/digest not already ingested; same id with different bytes is
   `KW-1209`; identical bytes are an idempotent no-op.
5. **Local offline-use budget** — number of local receipts produced for this capability must
   stay ≤ `maximum_offline_uses` (`KW-1203`). This is a local bound only; cross-device over-use
   is expected offline and is detected at reconciliation, not prevented here.

Admission outcomes are persisted as events: `capability_admitted`, `capability_quarantined`,
`capability_rejected`. A quarantined envelope is retained, never silently dropped.

## Offline double-use by design

Two isolated devices can both hold a copy of the same envelope and both deliver. The protocol
**does not** prevent this offline; it makes it attributable later: receipts carry the
capability digest, quantity, receipt id and operation id, and reconciliation flags
`OVER_QUANTITY` / `OVER_USE` / duplicate operation conflicts when the records meet. Any claim
that offline devices can prevent double-spend without connectivity would be false.

## Versioning

`0.1.<n>` patch-compatible for validators. Any change to canonical serialization, required
fields, signature coverage or enum values requires a new `0.<minor>` generation and a new
schema id. Version negotiation is explicit: an unsupported version is `KW-1003`, never silently
downgraded.

## Example

```json
{
  "protocol": "kw-capability",
  "version": "0.1.0",
  "envelope_id": "b1e5c1a2-4f3d-4a6b-9c7e-8d2f0a1b3c4d",
  "source": {
    "system": "test",
    "contract_version": "aw001-0.3",
    "record_digest": "sha256:8f7d…"
  },
  "authority": {
    "issuer_id": "mutual-aid-committee-7",
    "key_id": "issuer-key-2026-11",
    "policy_digest": "sha256:2a90…",
    "authorization_digest": "sha256:c41b…"
  },
  "capability": {
    "ticket_ref": "AW/2B/ticket-42",
    "action": "RELEASE_RESOURCE",
    "resource_class": "FOOD",
    "unit": "RATION",
    "maximum_quantity": 10
  },
  "constraints": {
    "not_before": "2026-11-07T00:00:00Z",
    "expires_at": "2026-11-14T00:00:00Z",
    "maximum_offline_uses": 2,
    "minimum_witnesses": 2,
    "allow_pending_review": true,
    "time_policy": "STRICT"
  },
  "signature": {
    "algorithm": "Ed25519",
    "value": "<88-char base64>"
  }
}
```

(The digest values above are abbreviated for readability; real envelopes carry a complete
`sha256:<64 lowercase hex>` string.)

## Non-claims

- A signed envelope does not prove the issuer was uncompromised or that the authorization is
  socially legitimate.
- The `source.system` field is self-declared.
- `geo_zone` scoping is not part of v0.1: region privacy via a short `geo_zone_hash` would be
  enumerable and is therefore not offered as a privacy feature.
- Threshold (M-of-N) issuer signing is `[PLANNED]`; v0.1 verifies a single Ed25519 signature and
  does not claim threshold semantics.
