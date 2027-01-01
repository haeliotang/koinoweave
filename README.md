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

**This is an offline kernel and protocol baseline, not a field-ready safety product.** The software
speaks protocol generation 0.2 only. Read the threat models ([general](docs/security/threat-model.md),
[cryptography and identity in 0.2](security/THREAT-MODEL.md)) and the
[residual risks](security/RESIDUAL-RISKS.md) before making any deployment claim.
Report vulnerabilities privately, see [`SECURITY.md`](SECURITY.md).

## Status at a glance

"Implemented" here means: code and tests of the producers. Generation 0.2 has **no gate record and no
independent review**; ADRs 0009 to 0014 are proposed, not
accepted; the maintainer accepted ADR 0015.

| Area | Status in generation 0.2 |
| ---- | ------------------------ |
| KW-001 capability envelope, KW-002 receipt, KW-CJ canonical encoding | **implemented + fixture-tested** |
| Composite post-quantum signatures, crypto policy, identities with key rotation and recovery (KW-004), ledger checkpoints (KW-005) | **implemented + fixture-tested** |
| Dual independent validators (Rust + Python) over one fixture corpus | **implemented** |
| Offline kernel: encrypted secret sealing, SQLite projections, hash-chained event log, durable outbox, stock/reservation accounting | **implemented** |
| Two-phase delivery: preparation, verification of witness signatures, commit; offline receipt bundles, provisional reconciliation, deterministic replay | **implemented + tested** |
| Signing as a witness | **test tooling only** (`kw dev witness-sign` with an unencrypted test key); no command for a real device |
| Weave records: export, import of grants, issuer directory | **implemented + tested** for `weave-record/2` (`kw weave2`), see [ADR 0015](docs/adr/0015-weave-record-2.md); not tried with real containers of another project. Containers of the retired `weave-record/1` are not written any more, and reading them is **off by default**, see [ADR 0014](docs/adr/0014-retired-weave-format-off-by-default.md) |
| KW-003 transport framing, fragmentation/reassembly, dedupe, TTL relay queue, QR/text bundles | **implemented** (software layer; no radio driver) |
| Android BLE / Wi-Fi Direct / Nostr transports | **not implemented** (Gate G2) |
| Semaphore/Groth16 anonymous qualification, nullifiers | **not implemented** (Gate G3) |
| Cashu/BDHKE e-cash, NUT-07 settlement, final settlement authority | **not implemented** (Gate G4 research) |
| Axioweave live integration, Traceweave import, independent security review | **not implemented** (Gate G5) |
| Duress PIN / silent wipe / SQLCipher-grade full-DB encryption | **not claimed** |

The only cross-device path is files, KW-003 frames, or KWQ1 text/QR lines. There
is no radio code and no network adapter.

### Gate status of generation 0.1 (historical)

These records were made for generation 0.1 and its artifacts. **None of them applies to 0.2**
([ADR 0009](docs/adr/0009-post-quantum-composite-signatures.md)), which has no gate record yet.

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
  kw-contract     KW-001/002/004/005 types, KW-CJ canonical JSON, validation, error registry
  kw-crypto       composite ML-DSA + classical signatures, SLH-DSA recovery keys, crypto policy
  kw-ledger       hash-chained append-only event log primitives
  kw-storage      SQLite projections + sealed secrets (XChaCha20-Poly1305) + outbox
  kw-allocation   stock, reservation and delivery accounting invariants
  kw-settlement   provisional receipt reconciliation; conflicts are preserved, never settled
  kw-identity     identity boundary; ZK is explicitly NOT implemented (Gate G3)
  kw-transport    KW-003 framing, reassembly, dedupe, TTL relay queue, QR/text bundles
  kw-kernel       device state machine: admission, delivery, bundles, reconciliation, replay
  kw-bridge-aw    candidate AW-001 -> KW-001 mapping (mapping only; not connected)
  kw-bridge-trace optional audit export (opt-in; not a Traceweave integration)
  kw-bridge-weave export of receipts as weave records, key binding, owner co-signature
  kw-weave-intake import of weave containers, issuer directory, derivation of capabilities
  kw-ffi          read-only C interface for other platforms
specs/            JSON Schemas: KW-001 to KW-005, bundle, recovery file, interop binding and others
fixtures/         corpora of 0.2 and 0.1 (frozen), weave samples (test keys are public test vectors)
tools/            independent Python validators: pyvalidator (0.1, frozen), pyvalidator_v2 (0.2)
docs/             architecture, threat model, gates/acceptance, ADRs, protocol specs
security/         design, threat model, residual risks, crypto inventory and policy
scripts/          checks and end-to-end offline demo
```

The kernel's invariant set is described in [`docs/architecture/overview.md`](docs/architecture/overview.md).
The gate model and acceptance rules are in [`docs/acceptance/gates.md`](docs/acceptance/gates.md).

## Quick start

Requires Rust 1.89+ (edition 2024) and Python 3.11+ for the 0.1 validator (3.12+ for the one of
generation 0.2, see [`tools/pyvalidator_v2/README.md`](tools/pyvalidator_v2/README.md)).

```bash
cargo build --workspace
cargo test --workspace

# Independent Python validators over the shared corpora: 0.2, and the frozen 0.1 (G0)
python3 tools/pyvalidator_v2/validator.py --corpus fixtures/contract-0.2
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract

# End-to-end offline demo (three scenarios: witnessed delivery, over-use found
# in reconciliation, key replacement)
./scripts/demo_offline_handoff.sh
```

The Rust conformance test (`crates/kw-contract/tests/contract/corpus.rs`) evaluates the same 0.2
fixtures independently; the two implementations must produce identical accept/reject results and
error codes. The 0.1 corpus is frozen evidence and is checked by its Python validator only.

## Manual offline walkthrough

One station gives out two rations against a capability, with one witness. The block runs as it is
in `bash` after `cargo build -p kw-cli`; a test runs it too
(`apps/kw-cli/tests/readme.rs`).

```bash
KW="${KW:-target/debug/kw}"
DEMO="$(mktemp -d)"
DIR="$DEMO/station"
POLICY="sha256:1111111111111111111111111111111111111111111111111111111111111111"
EVIDENCE="sha256:2222222222222222222222222222222222222222222222222222222222222222"
field() { awk -F': ' -v name="$1" '$1 == name {print $2}'; }

# Issuer and witness (TEST-ONLY tooling; not part of the deployed protocol)
ISSUER_ID="$("$KW" dev identity --out "$DEMO/issuer" | field identity_id)"
WITNESS_ID="$("$KW" dev identity --out "$DEMO/witness" | field identity_id)"
CAPABILITY="$("$KW" dev issue-capability --issuer "$DEMO/issuer" --policy-digest "$POLICY" \
  --max-quantity 10 --min-witnesses 1 --out "$DEMO/capability.json" | field digest)"

# Station device. Without --passphrase-file the passphrase is asked for on the terminal. Keep the
# recovery file and its passphrase away from the device.
(umask 077; echo "walkthrough only, not a secret" > "$DEMO/passphrase")
"$KW" --data-dir "$DIR" init --recovery-out "$DEMO/station.recovery" \
  --passphrase-file "$DEMO/passphrase"

# In real use compare the full identity ids with their owners first.
"$KW" --data-dir "$DIR" trust add --identity-id "$ISSUER_ID" \
  --records "$DEMO/issuer/identity.json" --policy-digest "$POLICY" \
  --accept-unestablished-provenance
"$KW" --data-dir "$DIR" peer add --identity-id "$WITNESS_ID" \
  --records "$DEMO/witness/identity.json" --role witness
"$KW" --data-dir "$DIR" time anchor --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --uncertainty 0
"$KW" --data-dir "$DIR" stock add --item-id food-1 --class FOOD --unit RATION --quantity 10
"$KW" --data-dir "$DIR" capability import --file "$DEMO/capability.json"

"$KW" --data-dir "$DIR" delivery prepare --capability "$CAPABILITY" --item food-1 \
  --quantity 2 --evidence-digest "$EVIDENCE" --witness "$WITNESS_ID" --out "$DEMO/proposal.json"
"$KW" dev witness-sign --proposal "$DEMO/proposal.json" --witness "$DEMO/witness" \
  --out "$DEMO/witness-sig.json"
"$KW" --data-dir "$DIR" delivery commit --proposal "$DEMO/proposal.json" \
  --witness-sig "$DEMO/witness-sig.json"
"$KW" --data-dir "$DIR" receipt export --out "$DEMO/bundle.json"
"$KW" --data-dir "$DIR" replay
```

All `kw dev ...` commands are demo/test tooling. They write their secret keys unencrypted into a
directory and are not part of a deployment surface.

## Protocol artifacts

Generation 0.2 is what the software speaks; it accepts no 0.1 artifacts. The index is
[`docs/protocols/README-0.2.md`](docs/protocols/README-0.2.md).

- [`docs/protocols/signatures-0.2.md`](docs/protocols/signatures-0.2.md) — composite post-quantum signatures, key ids, crypto policy
- [`docs/protocols/canonical-encoding-0.2.md`](docs/protocols/canonical-encoding-0.2.md) — KW-CJ canonical JSON and digests
- [`docs/protocols/kw-001-capability-0.2.md`](docs/protocols/kw-001-capability-0.2.md) — offline capability envelope
- [`docs/protocols/kw-002-receipt-0.2.md`](docs/protocols/kw-002-receipt-0.2.md) — layered-evidence execution receipt
- [`docs/protocols/kw-003-transport.md`](docs/protocols/kw-003-transport.md) — framing, fragmentation, TTL relay, QR/text bundles
- [`docs/protocols/kw-004-identity-0.2.md`](docs/protocols/kw-004-identity-0.2.md) — identities, key rotation, recovery and revocation
- [`docs/protocols/kw-005-ledger-checkpoint-0.2.md`](docs/protocols/kw-005-ledger-checkpoint-0.2.md) — signed checkpoints of the ledger
- [`docs/protocols/validation-0.2.md`](docs/protocols/validation-0.2.md) — validation pipeline and fixture contract
- [`docs/protocols/error-codes-0.2.md`](docs/protocols/error-codes-0.2.md) — `KW-*` error registry

The 0.1 documents and `fixtures/contract` stay as the record of the first generation.

## Security posture (short version)

- A signed capability proves *who signed a statement*, not that the authorization is still
  socially legitimate, unrevoked, or uncoerced.
- Offline devices **cannot prevent** double-spend of an authorization. Reconciliation detects
  over-use/over-quantity **when the records meet and were accepted**; it does not adjudicate or
  auto-punish. Two receipts of one executor with the same `receipt_id` are reported as a conflict.
  Receipts that a device refuses, for example by a key that `kw identity recover` declared
  compromised, are listed as unaccepted receipts: they are not counted and need review. So hand over
  receipts before you recover.
- A receipt is a device-signed claim plus optional witness attestations. It does not prove
  physical delivery; evidence strength is layered and documented.
- Zero-knowledge anonymity is not implemented. `kw-identity` ships only honest "not implemented"
  boundaries.
- Database encryption is field-level authenticated encryption for secret material, with a
  separate `0600` key file. It is **not** SQLCipher-grade full-database encryption, and no duress
  or verifiable-erasure guarantee is offered.
- Time is an anchor-plus-drift estimate, not a cryptographic time source; uncertain windows
  quarantine or defer high-risk actions.
- An attacker has to break both halves of a composite signature. Both signature suites use ML-DSA from
  one library, so a failure of ML-DSA itself needs a new suite and protocol version.
- `weave-record/1` is retired. `kw` does not write it any more; importing it and deriving capabilities
  from it need `--accept-retired-weave-1` at every call.
- The boundary to `weave-record/1` stays classical. Capabilities derived from it are marked
  `CLASSICAL_ONLY` and need explicit trust.
- Losing the recovery file or its passphrase means a new identity. A stolen recovery file can end the
  identity or block it for good, also after its key was replaced.
- A device cannot see that it was rolled back as a whole. Only a checkpoint kept elsewhere shows it.
- There is no FIPS certification and no independent audit.

See [`security/RESIDUAL-RISKS.md`](security/RESIDUAL-RISKS.md), [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md),
[`docs/security/threat-model.md`](docs/security/threat-model.md) and
[`docs/adr/0005-claims-vs-deployment-authorization.md`](docs/adr/0005-claims-vs-deployment-authorization.md).

## Development

```bash
scripts/run_checks.sh --list
scripts/run_checks.sh fmt clippy test        # during work
scripts/run_checks.sh                        # everything; NOT RUN is not PASS
```

[`CONTRIBUTING.md`](CONTRIBUTING.md) names the tools it needs, among them the packages for the Python
validators. The workspace is a candidate protocol baseline; no gate is claimed for generation 0.2.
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

Koinoweave uses layered licensing: **AGPL-3.0-or-later** for applications, daemon, CLI, kernel, engine and operational scripts; **Apache-2.0** for the crates `kw-contract` and `kw-crypto`, JSON Schemas, fixtures and the independent validator; **CC-BY-4.0** for documentation. Brand assets are excluded under `LicenseRef-Inceptless-Brand`. See [`LICENSING.md`](LICENSING.md) and [`LICENSE`](LICENSE). Contributions require the Inceptless CLA; the maintainer confirms the signature before merging.
