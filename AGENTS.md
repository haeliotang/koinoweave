<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Rules for agents and contributors

**Replies to the maintainer are in Chinese.** Code, comments, commit messages and documents stay in the language of the file.

Setup and the CLA are in `CONTRIBUTING.md`, licences in `LICENSING.md`. This file has the rules that are easy to break.

## Before you change anything

- Cryptography, identity or storage of keys: read `security/DESIGN.md` (normative), then ADR 0009 to 0013.
- Adding, replacing or retiring an algorithm: follow `crates/kw-crypto/README.md`.
- Format changes: `docs/protocols/*-0.2.md`. Changed bytes, signature coverage, members, suites or purposes need a new version.

## Cryptography

- Primitives, randomness, key derivation and sealing live in `crates/kw-crypto` only. Other crates call it. Exceptions: `sha2` over public data, and the pinned external verifier `hyphaweave-verify` in `kw-weave-intake`, which brings
  its own primitives and only verifies.
- Never write a primitive, a combiner, a KDF construction or a random source. Use a published standard and a maintained library.
- Every signature has a `Purpose`, every check a `Usage`. `History` and `VouchedHistory` never grant or restore authority. When in doubt it is `New`.
- No fallback, no negotiation, no "try the other suite". Unknown or forbidden is an error.
- Keys and suites come from the local registry, never from the message. Signature bytes are never an identifier.
- Ed25519 alone is allowed only for `weave-record/1`, through `kw_crypto::weave`.
- No key establishment without its own ADR; it starts with a standardized hybrid KEM.
- No secret in logs, errors, `Debug` output, events, exports, command lines or Git. Test keys are marked as such.

## Frozen, never edit

`docs/acceptance/records/**`, `docs/strategy/**`, `scripts/evidence/**`, `scripts/ic-r0/**`, `fixtures/contract/**`, `fixtures/weave-record/{j1,j2,keys}/**`, the 0.1 protocol documents and schemas,
the texts of ADR 0001 to 0008, `security/frozen-corpora.sha256`, `security/frozen-documents.sha256`. `fixtures/contract-0.2/**` is regenerated only after a ruling by the maintainer.

## Tests

- Never delete, skip, ignore or weaken a test to get a green run. If a test is wrong, say so and explain why.
- A fix of a security defect comes with a test that fails without the fix.
- Rust and the Python validator are independent. Do not port code from one to the other to make them agree.

## Checks

```bash
scripts/run_checks.sh --list
scripts/run_checks.sh fmt clippy test        # during work
scripts/run_checks.sh                        # before you hand over
```

A change of cryptography or dependencies also needs `scripts/run_checks.sh crypto-inventory crypto-inventory-controls deny apache-licences frozen-corpora validator-0.2 vectors-0.2`.
NOT RUN is not PASS. Report what was run, the result, and what was not run.

## Git and claims

- Do not push, merge, tag, force or rewrite history without the maintainer's explicit word.
- Never claim certification, an independent audit, acceptance or absolute security. A green run is producer evidence only (ADR 0005).
- Sign-offs for generation 0.1 say nothing about 0.2. ADRs stay *Proposed* until the maintainer accepts them.
- New limits go into `security/RESIDUAL-RISKS.md`.
- No local paths, user names or temporary files in committed text. Keep text short and plain.
