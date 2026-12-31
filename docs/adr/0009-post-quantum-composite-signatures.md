<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0009: Post-quantum composite signatures and crypto agility

**Status:** Proposed; implemented on branch `crypto/pq-agility`, not accepted by the maintainer · **Date:** v0.2 — 2026-12-26 · **Scope:** signature algorithms, suite and policy model, contract generation 0.2.

---

## Context

Generation 0.1 signs everything with Ed25519, and the algorithm, key size and signature size are fixed in schemas, decoders and fixtures. An attacker with a
quantum computer can forge such signatures and so issue capabilities, receipts and witness statements. The algorithm cannot be changed without a new protocol generation.
There are no deployed users, so a breaking change is cheapest now. The project has no network protocol, no key establishment and no recipient encryption, so there is no key-exchange problem to solve.

Advice on curves in December 2026, as far as it goes:

- **NSA** ([advisory](https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf)): when taking inventory,
  check algorithms that are not approved for CNSA; it names EdDSA and curves other than P-384 and P-521. It does not say that EdDSA is broken.
- **BSI** ([notice](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html), 2026-12-18): replace 256-bit curves early by curves of at least 384 bits.
  The results behind this are not scientifically validated and there is no immediate danger. If they are confirmed, P-384 could also fall below the 120-bit target. This concerns the classical half of
  the preferred suite. The advice on post-quantum algorithms is unchanged.

## Decision

1. **Composite signatures as standardized.** RFC 10073 byte for byte, no combiner of our own. Preferred `id-MLDSA87-ECDSA-P384-SHA512`, allowed `id-MLDSA65-Ed25519-SHA512`. Both halves must verify.
2. **Recovery root on a different assumption.** Pure SLH-DSA-SHA2-192s, used only for identity recovery (ADR-0010).
3. **Closed suite set, literal ids, one purpose per signature.** The purpose is the signature context. The verification key and suite come from the local registry, never from the message.
4. **Agility by policy, not by negotiation.** A versioned default-deny table (suite, purpose) → status decides signing, new acceptance and history separately. A device can only tighten it. Retiring a suite does not erase history.
5. **Two code bases for each signature primitive.** Production uses AWS-LC and RustCrypto `slh-dsa`; tests check against independent implementations in Rust and Python. Argon2id and XChaCha20-Poly1305 have
   one Rust code base, checked with published values and by the Python check of the recovery file.
6. **Signature bytes are not identity.** Signing is hedged and signatures are malleable, so artifacts are identified by a content digest without signature values.
7. **Symmetric primitives stay.** SHA-256 and XChaCha20-Poly1305 keep adequate strength.
8. **Generation 0.2 replaces 0.1 at runtime.** 0.1 specs, fixtures and the 0.1 Python validator stay as history. No fallback, no dual acceptance.
9. **No KEM now.** If key establishment is ever added it MUST start with a standardized hybrid KEM and its own ADR.

Normative text: `docs/protocols/README-0.2.md` and the documents it lists.

## Consequences

**Positive.** Forging needs a break of both halves; the recovery signature depends on neither lattices nor curves; an algorithm can be withdrawn by policy and replaced through `recover`.

**Negative.** If lattices and curves are both broken, the recovery key can still end an identity for good, but resuming needs a new operational suite, because `recover` installs a composite key.
Both operational suites use ML-DSA from the same library (ADR 0012, *Limits*). A signature grows from 64 bytes to about 4.7 KB, so bundles, QR sequences and exports grow several times. More dependencies, one of them in C. ECDSA nonces and ML-DSA
hedging values are drawn inside AWS-LC, which aborts the process if its entropy source fails (recorded in `security/RESIDUAL-RISKS.md`).

**Evidence does not carry over.** Every existing sign-off, gate record and acceptance evidence was made for generation 0.1 and its artifact set. None of it applies to 0.2 (ADR-0005, decision 4). The old records stay
unchanged; 0.2 has no passing gate record, no independent review and no deployment authorization until new ones are made.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| ML-DSA alone | A flaw in a young algorithm or its implementation would be enough to forge |
| Own hybrid of two signatures | Unreviewed combiner; no official vectors; stripping and mixing risks |
| SLH-DSA for everything | 16 KB per signature; too large for receipts with witnesses |
| Keep 0.1 beside 0.2 | Downgrade path and double maintenance without a user who needs it |
| Free algorithm identifier with plug-ins | Turns unknown input into configuration; larger attack surface |

## Compliance and verification

- Official RFC 10073, ACVP and Wycheproof signature vectors pass in both Rust code bases; differential tests run between them.
- Of our crates only `kw-crypto` depends on primitive libraries; CI enforces it. Exception: `kw-weave-intake` uses the external verifier `hyphaweave-verify` at a pinned commit, which brings
  `curve25519-dalek`, `p256`, `p384` and `rsa`. It only verifies weave records and gives no KW authority by itself.
- Rust and Python return the same code for every fixture of `docs/protocols/validation-0.2.md`.

## References

- `security/DESIGN.md` sections 1, 2 and 4; `docs/protocols/signatures-0.2.md`; ADR-0005.
