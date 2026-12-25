<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-Error Codes v0.1.0

Status: `[IMPLEMENTED v0.1]` as `kw_contract::ErrorCode`; the fixture-validator subset is also
implemented in `tools/pyvalidator/`. Codes are stable identifiers. New codes are added; existing
codes are never renumbered or reused.

Error codes are reported with a machine-readable code and a free-text detail. Code strings are
part of the protocol surface: reconciliation reports, CLI output and audit exports may carry
them.

## Validation (KW-1xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-1001 | `SCHEMA_INVALID` | Document does not satisfy the schema or a structural semantic rule (calendar-invalid timestamp, duplicate witness key id, duplicate causality digest) |
| KW-1002 | `UNSUPPORTED_PROTOCOL` | `protocol` is not the expected identifier |
| KW-1003 | `UNSUPPORTED_VERSION` | `version` is outside the supported `0.1.<n>` generation |
| KW-1004 | `CANONICALIZATION_FAILED` | KW-CJ canonicalization rejected the value (e.g. non-integer number) |
| KW-1005 | `SIGNATURE_INVALID` | Ed25519 signature does not verify over the canonical signing payload |
| KW-1006 | `SIGNATURE_KEY_UNKNOWN` | `key_id` is absent from the local key/trust material |
| KW-1010 | `UNSUPPORTED_SIGNATURE_ALGORITHM` | `algorithm` is not `Ed25519` |
| KW-1011 | `DUPLICATE_WITNESS_KEY` | The same witness `key_id` appears more than once |

## Authorization and time (KW-11xx / KW-12xx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-1101 | `NOT_YET_VALID` | Local trusted-time interval is entirely before `not_before` |
| KW-1102 | `EXPIRED` | Local trusted-time interval is entirely after `expires_at` |
| KW-1103 | `TIME_UNVERIFIED` | No trusted time anchor; validity window cannot be established |
| KW-1104 | `TIME_BOUNDARY_UNCERTAIN` | Time interval overlaps a validity boundary, so the decision cannot be made safely |
| KW-1201 | `QUANTITY_EXCEEDS_CAPABILITY` | Requested quantity is larger than the capability maximum |
| KW-1202 | `QUANTITY_ZERO` | Requested quantity is zero |
| KW-1203 | `OFFLINE_USE_LIMIT_REACHED` | Local use count would exceed `maximum_offline_uses` |
| KW-1204 | `ACTION_NOT_PERMITTED` | Action is validly signed but not exercisable for this resource class under local policy |
| KW-1205 | `RESOURCE_CLASS_UNKNOWN` | `resource_class` is not in the registered resource-class set |
| KW-1206 | `UNIT_UNKNOWN` | `unit` is not in the registered unit set |
| KW-1207 | `ISSUER_NOT_TRUSTED` | `issuer_id` / `key_id` pair is not trusted locally |
| KW-1208 | `POLICY_NOT_ACCEPTED` | `policy_digest` is not accepted by the local trust record |
| KW-1209 | `ENVELOPE_REPLAYED` | Same `envelope_id` was already ingested with different bytes |
| KW-1210 | `ISSUER_KEY_REVOKED` | Trust record for this issuer key is revoked or outside its validity window |
| KW-1211 | `AUTHORITY_MISMATCH` | `authority.key_id` does not match the key that verified the signature |

## Allocation (KW-2xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-2001 | `STOCK_UNKNOWN` | No stock item with that id |
| KW-2002 | `INSUFFICIENT_AVAILABLE_STOCK` | `total - reserved - delivered` is below the request |
| KW-2003 | `RESERVATION_UNKNOWN` | No reservation with that id |
| KW-2004 | `RESERVATION_NOT_ACTIVE` | Reservation is already delivered or released |
| KW-2005 | `QUANTITY_OVERFLOW` | Quantity arithmetic would overflow |
| KW-2006 | `ALLOCATION_INVARIANT_VIOLATION` | `reserved + delivered > total` or other accounting invariant broken |
| KW-2007 | `DUPLICATE_STOCK_ITEM` | Stock item already registered |
| KW-2008 | `DUPLICATE_RESERVATION` | Reservation id already used |

## Settlement and receipts (KW-3xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-3001 | `CAPABILITY_UNKNOWN` | Receipt references a capability digest this device has not ingested |
| KW-3002 | `RECEIPT_ALREADY_INGESTED` | Same receipt digest already ingested (idempotent no-op, reported for observability) |
| KW-3003 | `RECEIPT_UNKNOWN_CAPABILITY` | Reconciliation cannot attribute receipt to any known capability |
| KW-3004 | `RECEIPT_SIGNATURE_INVALID` | Executor or witness signature on an imported receipt failed |
| KW-3005 | `WITNESS_MINIMUM_NOT_MET` | Witness count below the capability's policy minimum; receipt is corroborated but pending review |
| KW-3006 | `RECEIPT_TIME_ANOMALY` | Execution time is outside the capability's validity window |
| KW-3007 | `RECEIPT_OVER_USE` | Observed receipts exceed `maximum_offline_uses` |
| KW-3008 | `RECEIPT_OVER_QUANTITY` | Observed delivered quantity exceeds the capability maximum |
| KW-3009 | `RECEIPT_DUPLICATE_OPERATION` | Two different receipts claim the same `operation_id` |
| KW-3010 | `RECEIPT_DUPLICATE_DIGEST` | Same receipt digest appears more than once in the observed set |
| KW-3011 | `SETTLEMENT_NOT_FINAL` | Caller attempted to treat an offline acceptance as final settlement |
| KW-3012 | `RECEIPT_RESOURCE_MISMATCH` | Receipt resource class or unit differs from the capability it references |
| KW-3013 | `RECEIPT_ID_COLLISION` | An imported receipt reuses an existing `receipt_id` with different canonical content; the import is rejected atomically |

## Storage, ledger, replay (KW-4xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-4001 | `STORAGE_IO` | SQLite I/O or transaction failure |
| KW-4002 | `STORAGE_CORRUPT` | Database integrity check failed |
| KW-4003 | `STORAGE_KEY_UNAVAILABLE` | Local keystore cannot be opened or has wrong permissions |
| KW-4004 | `SECRET_DECRYPT_FAILED` | Authenticated decryption of a sealed secret failed (wrong key, tamper, corruption) |
| KW-4005 | `EVENT_CHAIN_BROKEN` | Ledger hash chain does not link |
| KW-4006 | `REPLAY_MISMATCH` | Deterministic replay produced a different state digest |
| KW-4007 | `STATE_INVARIANT_VIOLATION` | Stored projections violate a kernel invariant |

## Transport (KW-5xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-5001 | `FRAME_MALFORMED` | Header magic/version/reserved/length inconsistent |
| KW-5002 | `FRAME_CRC_MISMATCH` | Per-frame CRC32 does not match payload |
| KW-5003 | `FRAME_OVERSIZE` | Frame or message exceeds the configured budget |
| KW-5004 | `REASSEMBLY_INCOMPLETE` | Chunks missing; caller should not treat the message as received |
| KW-5005 | `MESSAGE_EXPIRED` | TTL reached zero before forwarding/handling |
| KW-5006 | `UNSUPPORTED_FRAME_VERSION` | Frame version unsupported |
| KW-5007 | `BUNDLE_MALFORMED` | Offline text bundle chunk header or digest invalid |
| KW-5008 | `EMPTY_MESSAGE` | Zero-length message |
| KW-5009 | `FRAME_METADATA_MISMATCH` | Chunks disagree about chunk count or total length |
| KW-5010 | `MESSAGE_ID_MISMATCH` | Reassembled body does not hash to the advertised message id |
| KW-5011 | `QUEUE_CAPACITY_EXCEEDED` | Store-and-forward queue refuses another entry |

## Kernel / identity (KW-6xxx–KW-7xxx)

| Code | Name | Meaning |
| ---- | ---- | ------- |
| KW-6001 | `INVALID_STATE_TRANSITION` | Operation attempted in a state that does not permit it |
| KW-6002 | `QUARANTINED` | Record is quarantined pending review; operation refused |
| KW-6003 | `DUPLICATE_OPERATION` | Same operation id executed twice locally |
| KW-6004 | `DEVICE_NOT_INITIALIZED` | Device directory has not been initialized |
| KW-6005 | `UNSUPPORTED_ACTION` | Capability action is not implemented by this kernel |
| KW-7001 | `ZK_NOT_IMPLEMENTED` | Anonymous qualification proof requested; Gate G3 is not implemented in v0.1 |
| KW-7002 | `NULLIFIER_SCOPE_REUSED` | Event-scoped nullifier already used (reserved for Gate G3; not produced in v0.1) |
| KW-7003 | `DEV_ISSUER_DISABLED` | Development issuer requested without an explicit test-only build/flag |
