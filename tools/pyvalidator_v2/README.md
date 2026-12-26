<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: Apache-2.0
-->

# Independent validator for protocol generation 0.2

Written from `docs/protocols/*-0.2.md`, `specs/` and `security/DESIGN.md` only. It shares no code with the Rust crates and none with the 0.1 validator in
`tools/pyvalidator`, which stays unchanged. A disagreement between the two sides is a defect in one of them or in the documents; do not copy behaviour across.

| File | Content |
|---|---|
| `encoding.py` | strict JSON, KW-CJ, base64, timestamps |
| `crypto.py` | suites, key and signature rules, RFC 10073 composites, policy |
| `schema.py` | Draft 2020-12 schemas, patterns match whole strings |
| `identity.py` | KW-004 records, import, state function, key states |
| `artifacts.py` | KW-001, KW-002, KW-005, binding, carriers, sidecar |
| `recovery.py`, `ledger.py` | recovery file; event hashes and checkpoint check |
| `validator.py` | command line and corpus check |
| `check_vectors.py` | published RFC 10073, ACVP and Wycheproof vectors |
| `generate_corpus.py`, `corpus_tools.py` | `fixtures/contract-0.2` |
| `test_validator.py` | what fixtures cannot express, and the tools themselves |

ML-DSA, ECDSA, Ed25519 and Argon2id come from `cryptography`; SLH-DSA and XChaCha20-Poly1305 from `pycryptodome`. Its ML-DSA is not used: it shares an origin with
AWS-LC, which the Rust side uses. Signing here is for test keys only and is not constant time.

```sh
python3 -m venv VENV        # outside the repository; Python 3.12 or later
VENV/bin/python -m pip install --require-hashes --only-binary :all: -r tools/pyvalidator_v2/requirements.txt
VENV/bin/python tools/pyvalidator_v2/validator.py --corpus fixtures/contract-0.2
VENV/bin/python tools/pyvalidator_v2/test_validator.py
VENV/bin/python tools/pyvalidator_v2/check_vectors.py crates/kw-crypto/tests/vectors
```

`requirements.txt` pins `cryptography` 51.0.1, which has no wheel for Intel Macs. The 0.1 validator also runs with these versions.
