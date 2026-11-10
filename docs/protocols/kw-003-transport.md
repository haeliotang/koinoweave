<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-003 Offline Transport Framing v0.1

Status: `[IMPLEMENTED v0.1]` for framing, fragmentation, reassembly, integrity, dedupe and
text/QR bundle encoding in `kw-transport`. `[NOT IMPLEMENTED]` for BLE GATT, Wi-Fi Direct,
mDNS, libp2p/Nostr relays and any hardware driver — those are Gate G2/G5 work. This protocol is
transport-independent: it specifies bytes, not radios.

## Scope and non-claims

KW-003 is a **replication framing layer** for already-signed artifacts (KW-001 envelopes,
KW-002 receipts, audit bundles). It provides:

- fragmentation of a message into MTU-sized frames;
- reassembly with metadata consistency and content integrity checks;
- content-addressed message ids for duplicate suppression and store-and-forward;
- hop budget (TTL) semantics for epidemic flooding;
- a text encoding for physical/TTL-independent channels (QR, NFC payload, USB paste).

It explicitly does **not** provide: confidentiality, authentication, source anonymity,
guaranteed delivery, ordering, or resistance to RF traffic analysis. Signed KW-001/KW-002
objects inside a message provide authentication of their own contents; frame headers are
unauthenticated and MUST NOT be trusted for security decisions. Anyone can forge frames.

## Frame layout

All integers are big-endian. A frame is exactly `36 + payload_len` bytes.

| Offset | Size | Field | Rule |
| -----: | ---: | ----- | ---- |
| 0 | 2 | `magic` | `0x4B57` (`KW`) |
| 2 | 1 | `version` | `0x01`; other values → `KW-5006` |
| 3 | 1 | `kind` | `0x01` DATA, `0x02` CONTROL |
| 4 | 1 | `flags` | MUST be `0x00` in v0.1 |
| 5 | 1 | `reserved` | MUST be `0x00` in v0.1 |
| 6 | 16 | `message_id` | first 16 bytes of `SHA-256(message body)` |
| 22 | 2 | `chunk_index` | 0-based |
| 24 | 2 | `chunk_count` | total chunks, ≥ 1 |
| 26 | 4 | `total_len` | total message length in bytes |
| 30 | 4 | `payload_crc32` | CRC-32/ISO-HDLC (IEEE) of this frame's payload only |
| 34 | 2 | `payload_len` | bytes of payload following the header |
| 36 | n | `payload` | payload bytes |

Validation order on decode: minimum length → magic/version/flags/reserved → payload length
consistency → chunk bounds (`chunk_index < chunk_count`, `chunk_count ≥ 1`,
`chunk_index`/`chunk_count`/`total_len` coherent) → message size budget → CRC. Failures map to
`KW-5001`, `KW-5006`, `KW-5003`, `KW-5002` respectively (see `docs/protocols/error-codes.md`).

## Fragmentation and reassembly

`fragment(body, frame_payload_bytes)`:

- rejects empty body (`KW-5008`) and `frame_payload_bytes == 0`;
- rejects body larger than the configured message budget (`KW-5003`);
- computes `message_id`, splits body into `ceil(total_len / frame_payload_bytes)` chunks,
  each carrying `total_len` and its CRC.

`Reassembler`:

- accepts frames in any order, duplicates of identical chunks are idempotent no-ops;
- a chunk index repeated with different payload bytes, or a frame with different
  `chunk_count`/`total_len`, fails with `KW-5009` and does not corrupt existing state;
- bounds the number of concurrently pending messages (default 16) and the maximum message
  size; exceeding the pending-message bound evicts the oldest incomplete message (policy, not
  security);
- on completion concatenates, verifies `SHA-256(body)[0..16] == message_id`
  (`KW-5010` otherwise), removes state, returns the body.

Default budgets are **policy configuration**, not protocol constants: default frame payload
220 bytes (usable over BLE ATT), maximum message 1 MiB, maximum 65 535 chunks. Deployments may
raise/lower frame payload; both peers must be configured compatibly. Fragmentation size is NOT
part of the message identity.

## Duplicate suppression and store-and-forward

- `message_id = SHA-256(body)[0..16]` makes identity a function of content. Two logically
  distinct transmissions of identical bytes are the same message by design; callers that need
  semantic re-issuance must change the signed object (new id/timestamp).
- `DedupeCache` keeps seen ids in access order and evicts the least-recently-observed id when
  full. Default capacity 4096. A false eviction may cause a duplicate relay; it does not cause
  duplicate state changes because kernel ingestion is idempotent by artifact digest.
- `RelayQueue` is a bounded store-and-forward buffer. `admit` refuses `ttl == 0`
  (`KW-5005`), duplicates (`Duplicate` outcome), and entries beyond capacity
  (`KW-5011`). `take_forwardable` returns up to a caller budget of entries with TTL already
  decremented; the caller rebroadcasts the body as new frames. Entries reaching TTL 0 are not
  re-queued. TTL defaults to 7 hops; the value is risk-policy configuration, not a protocol
  guarantee.

Flooding is an epidemic protocol: it is expected to waste bandwidth and to be observable by
RF monitoring. No claim is made that TTL prevents all loops or that dedupe prevents all
network storms in adversarial conditions; limits bound the damage.

## Text / QR bundle encoding

For sneakernet and QR channels, a body is encoded as an ordered list of ASCII lines:

```
KWQ1:<index>/<count>:<digest16>:<base64>
```

- `index` is 1-based, `count` is the number of lines, `digest16` is the first 8 bytes of
  `SHA-256(body)` as 16 lowercase hex characters, `base64` is standard Base64 with padding of
  the body slice.
- Default chunk size 600 raw bytes per line (about 800 Base64 characters) — chosen to fit a
  high-density QR code; it is configurable.
- A decoder requires exactly one line per index in `1..=count`, consistent digest and count,
  valid Base64, and total decoded size within budget. Any violation is `KW-5007`.
- Lines may be shown as QR codes or copied by hand in any order. Losing any line loses the
  whole message; there is no fountain coding in v0.1.

## Relationship to other layers

```
KW-001 / KW-002 artifacts (canonical JSON, Ed25519)
        │  bundle serialization (kernel)
        ▼
KW-003 message bytes ──► frames ──► radio / QR / sneakernet ──► frames ──► message bytes
        │                                                          │
        └────────────── dedupe / TTL / reassembly ─────────────────┘
                                   │
                                   ▼
                    kernel ingestion (idempotent, by artifact digest)
```

Transport never parses or re-signs KW-001/KW-002 bytes. If a bundle fails signature validation
after reassembly, the kernel rejects it; the transport layer reports only framing errors.
