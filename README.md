<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/koinoweave-mono-inverse.svg">
    <img src="assets/brand/koinoweave-mono.svg" alt="Koinoweave — Commons" width="128">
  </picture>
</p>

# Koinoweave

**Offline-first, privacy-preserving, auditable edge protocol for communities to coordinate essential resources without continuous connectivity or centralized coordination.**

> Koinoweave 是一套离线优先、隐私保护、可审计的边缘互助协议，使社区在缺乏持续网络和中心协调服务的条件下，仍能验证授权、分配必要资源，并在恢复连接后对行动进行核验与纠错。

Koinoweave is the edge layer of the Inceptless matrix: **Axioweave** decides what is
authorized, **Koinoweave** verifies authorization and coordinates delivery offline, and
**Traceweave** records audit evidence. Koinoweave is an independent protocol and repository
developed and maintained by **Inceptless**; it does not modify Axioweave's frozen contracts and
does not treat Traceweave internals as a stable API.

**This v0.1 is an offline kernel and protocol baseline, not a field-ready safety product.** Read
[`docs/security/threat-model.md`](docs/security/threat-model.md) before making any deployment
claim.

## Status at a glance

| Area | v0.1 status |
| ---- | ----------- |
| KW-001 capability envelope, KW-002 receipt, KW-CJ canonical encoding | **implemented + fixture-tested** |
| Dual independent validators (Rust + Python) over one fixture corpus | **implemented** (Gate G0 evidence) |
| Offline kernel: encrypted secret sealing, SQLite projections, hash-chained event log, durable outbox, stock/reservation accounting | **implemented** |
| Two-phase witnessed delivery, offline receipt bundles, provisional reconciliation, deterministic replay | **implemented + tested** |
| KW-003 transport framing, fragmentation/reassembly, dedupe, TTL relay queue, QR/text bundles | **implemented** (software layer; no radio driver) |
| Android BLE / Wi-Fi Direct / Nostr transports | **not implemented** (Gate G2) |
| Semaphore/Groth16 anonymous qualification, nullifiers | **not implemented** (Gate G3) |
| Cashu/BDHKE e-cash, NUT-07 settlement, final settlement authority | **not implemented** (Gate G4 research) |
| Axioweave live integration, Traceweave import, security review | **not implemented** (Gate G5) |
| Duress PIN / silent wipe / SQLCipher-grade full-DB encryption | **not claimed** |

The only cross-device path shipped in v0.1 is files, KW-003 frames, or KWQ1 text/QR lines. There
is no radio code and no network adapter.

### Gate status

| Gate | Status |
| --- | --- |
| G0 — contract/crypto conformance | **VALIDATED (producer evidence)** — `docs/acceptance/records/G0-G1-2026-11-07/`; not independently reproduced, **GRANTED: no** |
| G1 — offline kernel | **VALIDATED (producer evidence)** — same record; **GRANTED: no** |
| G2A — two-device offline handoff | **PLANNED / interface draft** — T02/T03 read-only FFI producer-checked; independent review pending. See [`docs/acceptance/G2A-plan.md`](docs/acceptance/G2A-plan.md) |
| G2B/G2C, G3, G4 final settlement, G5 | not started / not implemented |
| Real pilot authorization | **not granted** — separate institutional record, never inferred from tests |

`IMPLEMENTED`, `VALIDATED` and `GRANTED` are distinct; see the gate model for the definitions. This
repository contains producer evidence, not an independent security review.

## Architecture (workspace)

```
apps/
  koinod          minimal headless daemon: NDJSON control loop over the local kernel
  kw-cli          `kw` operator CLI (all offline)
crates/
  kw-contract     KW-001/002 types, KW-CJ canonical JSON, Ed25519 verification, error registry
  kw-ledger       hash-chained append-only event log primitives
  kw-storage      SQLite projections + sealed secrets (XChaCha20-Poly1305) + outbox
  kw-allocation   stock, reservation and delivery accounting invariants
  kw-settlement   provisional receipt reconciliation; conflicts are preserved, never settled
  kw-identity     identity boundary; ZK is explicitly NOT implemented (Gate G3)
  kw-transport    KW-003 framing, reassembly, dedupe, TTL relay queue, QR/text bundles
  kw-kernel       device state machine: admission, delivery, bundles, reconciliation, replay
  kw-bridge-aw    candidate AW-001 -> KW-001 mapping (mapping only; not connected)
  kw-bridge-trace optional minimal audit export (opt-in; not a Traceweave integration)
specs/            JSON Schemas for KW-001 and KW-002
fixtures/         G0 fixture corpus + canonicalization vectors (test keys are public test vectors)
tools/pyvalidator independent Python validator + deterministic fixture generator
docs/             architecture, threat model, gates/acceptance, ADRs, protocol specs
scripts/          end-to-end offline demo
```

The kernel's invariant set is described in [`docs/architecture/overview.md`](docs/architecture/overview.md).
The gate model and acceptance rules are in [`docs/acceptance/gates.md`](docs/acceptance/gates.md).

## Quick start

Requires Rust 1.88+ (edition 2024) and Python 3.11+ for the independent validator.

```bash
cargo build --workspace
cargo test --workspace

# G0: independent Python validator over the shared fixture corpus
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
python3 tools/pyvalidator/generate_fixtures.py   # deterministic regeneration

# End-to-end offline demo (two scenarios: witnessed delivery + double-spend detection)
./scripts/demo_offline_handoff.sh
```

The Rust G0 conformance test (`crates/kw-contract/tests/fixtures.rs`) evaluates the same
committed fixtures independently; the two implementations must produce identical
accept/reject results and error codes.

## Manual offline walkthrough

```bash
KW=target/debug/kw
DIR=/tmp/kw-demo/station

# Issuer side (TEST-ONLY tooling; not part of deployed protocol)
$KW dev keygen --out /tmp/kw-demo/issuer.key
$KW dev issue-capability --issuer-key-file /tmp/kw-demo/issuer.key \
  --issuer-id demo-issuer --key-id demo-issuer-key \
  --policy-digest sha256:1111... --max-quantity 10 --out /tmp/kw-demo/cap.json

# Station device
$KW --data-dir "$DIR" trust add --issuer-id demo-issuer --key-id demo-issuer-key \
  --public-key <issuer-pubkey> --policy-digest sha256:1111...
$KW --data-dir "$DIR" time anchor --at 2026-11-08T12:00:00Z --uncertainty 0
$KW --data-dir "$DIR" stock add --item food-1 --class FOOD --unit RATION --quantity 10
$KW --data-dir "$DIR" capability import --file /tmp/kw-demo/cap.json
$KW --data-dir "$DIR" delivery prepare --capability sha256:... --item food-1 \
  --quantity 2 --evidence-digest sha256:2222... --out /tmp/kw-demo/proposal.json
$KW dev witness-sign --proposal /tmp/kw-demo/proposal.json --witness-index 0 \
  --key-file /tmp/kw-demo/witness.key --out /tmp/kw-demo/witness-sig.json
$KW --data-dir "$DIR" delivery commit --proposal /tmp/kw-demo/proposal.json \
  --witness-sig /tmp/kw-demo/witness-sig.json
$KW --data-dir "$DIR" receipt export --out /tmp/kw-demo/bundle.json
$KW --data-dir "$DIR" replay
```

All `kw dev ...` commands are demo/test tooling. They generate deterministic, non-secret test
keys and are not part of a deployment surface.

## Protocol artifacts

- [`docs/protocols/kw-001-capability.md`](docs/protocols/kw-001-capability.md) — offline capability envelope
- [`docs/protocols/kw-002-receipt.md`](docs/protocols/kw-002-receipt.md) — layered-evidence execution receipt
- [`docs/protocols/kw-003-transport.md`](docs/protocols/kw-003-transport.md) — framing, fragmentation, TTL relay, QR/text bundles
- [`docs/protocols/canonical-encoding.md`](docs/protocols/canonical-encoding.md) — KW-CJ v1 canonical JSON and signature coverage
- [`docs/protocols/validation.md`](docs/protocols/validation.md) — deterministic validation pipeline and fixture contract
- [`docs/protocols/error-codes.md`](docs/protocols/error-codes.md) — stable `KW-*` error registry

## Security posture (short version)

- A signed capability proves *who signed a statement*, not that the authorization is still
  socially legitimate, unrevoked, or uncoerced.
- Offline devices **cannot prevent** double-spend of an authorization. Reconciliation detects
  over-use/over-quantity **when the records meet**; it does not adjudicate or auto-punish.
- A receipt is a device-signed claim plus optional witness attestations. It does not prove
  physical delivery; evidence strength is layered and documented.
- Zero-knowledge anonymity is not implemented. `kw-identity` ships only honest "not implemented"
  boundaries.
- Database encryption in v0.1 is field-level authenticated encryption for secret material, with a
  separate `0600` key file. It is **not** SQLCipher-grade full-database encryption, and no duress
  or verifiable-erasure guarantee is offered.
- Time is an anchor-plus-drift estimate, not a cryptographic time source; uncertain windows
  quarantine or defer high-risk actions.

See [`docs/security/threat-model.md`](docs/security/threat-model.md) and
[`docs/adr/0005-claims-vs-deployment-authorization.md`](docs/adr/0005-claims-vs-deployment-authorization.md).

## Development

```bash
cargo fmt --all
cargo test --workspace
cargo test -p kw-contract --test fixtures -- --nocapture   # G0 dual-validator evidence
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
```

The workspace is a candidate protocol baseline: `KW-G0` (contract/crypto conformance) and
`KW-G1` (offline kernel, fault/idempotency/replay) have local evidence; G2–G5 are not claimed.
Any real-world pilot requires a separate institutional authorization record — never inferred
from a test pass.

## About Inceptless

Koinoweave is developed and maintained by **Inceptless**, the parent organization behind the
Inceptless governance matrix (Axioweave + Traceweave). It is an independent protocol project:
local test passes and demos do not constitute a deployment authorization or a field-safety
guarantee.

- Parent organization: **Inceptless**
- Support and general enquiries: **support@inceptless.com**

## License

Koinoweave uses layered licensing: **AGPL-3.0-or-later** for applications, daemon, CLI, kernel, engine and operational scripts; **Apache-2.0** for the KW contract crate, JSON Schemas, fixtures and the independent validator; **CC-BY-4.0** for documentation. Brand assets are excluded under `LicenseRef-Inceptless-Brand`. See [`LICENSING.md`](LICENSING.md) and [`LICENSE`](LICENSE). Contributions require the Inceptless CLA; pull requests are merged only after the `license/cla` check passes.
