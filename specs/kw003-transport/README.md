# KW-003 transport

KW-003 defines binary framing, not a JSON artifact, so there is no JSON Schema here. The
normative specification is [`../../docs/protocols/kw-003-transport.md`](../../docs/protocols/kw-003-transport.md).
The reference implementation and its test vectors (fragmentation, reassembly, CRC, dedupe, TTL,
QR/text bundles) are in `crates/kw-transport`.

No radio drivers (BLE/Wi-Fi/Nostr) are implemented in v0.1; those are Gate G2/G5 work.
