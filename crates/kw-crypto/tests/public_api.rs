// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The public contract: suites, purposes, policy, signing, weave keys, sealing.

use kw_crypto::aead::{self, AeadError, AeadKey, Nonce};
use kw_crypto::kdf::{KdfError, KdfParams};
use kw_crypto::weave::{self, WrPublicKey, WrSecretKey};
use kw_crypto::{
    CryptoError, KeyId, Policy, PublicKey, Purpose, SecretKey, Status, Suite, Tightening, Usage,
    rng, sign, verify,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

const COMPOSITES: [Suite; 2] = [Suite::MlDsa87EcdsaP384, Suite::MlDsa65Ed25519];

#[test]
fn suite_ids_and_sizes_are_literal() {
    let table = Suite::ALL.map(|suite| {
        let signature = suite.signature_len();
        let (low, high) = (*signature.start(), *signature.end());
        (
            suite.id(),
            suite.public_key_len(),
            suite.secret_key_len(),
            low,
            high,
        )
    });
    assert_eq!(
        table,
        [
            ("id-MLDSA87-ECDSA-P384-SHA512", 2689, 96, 4635, 4731),
            ("id-MLDSA65-Ed25519-SHA512", 1984, 64, 3373, 3373),
            ("SLH-DSA-SHA2-192s", 48, 96, 16224, 16224),
        ]
    );
    for suite in Suite::ALL {
        assert_eq!(Suite::from_id(suite.id()), Ok(suite));
        assert_eq!(suite.id().parse(), Ok(suite));
    }
    for unknown in [
        "",
        "ed25519",
        "Ed25519",
        "ID-MLDSA65-Ed25519-SHA512",
        "SLH-DSA-SHA2-192s ",
    ] {
        assert_eq!(Suite::from_id(unknown).unwrap_err().code(), "KW-8001");
    }
}

#[test]
fn purposes_are_literal() {
    let names = Purpose::ALL.map(Purpose::name);
    assert_eq!(
        names,
        [
            "capability-issue",
            "receipt-execute",
            "receipt-witness",
            "identity-control",
            "identity-proof-of-possession",
            "identity-recovery",
            "ledger-checkpoint",
            "interop-key-binding",
        ]
    );
    for purpose in Purpose::ALL {
        assert_eq!(
            purpose.context(),
            format!("koinoweave/2/{}", purpose.name())
        );
        assert_eq!(Purpose::from_name(purpose.name()), Some(purpose));
        assert_eq!(serde_json::to_value(purpose).unwrap(), purpose.name());
    }
    assert_eq!(Purpose::from_name("koinoweave/2/capability-issue"), None);
}

#[test]
fn error_codes_are_stable() {
    let suite = Suite::MlDsa65Ed25519;
    let purpose = Purpose::ReceiptExecute;
    let codes = [
        CryptoError::SignatureInvalid,
        CryptoError::SuiteUnknown,
        CryptoError::NotPermitted { suite, purpose },
        CryptoError::PublicKeyMalformed(""),
        CryptoError::KeyMismatch,
        CryptoError::RandomFailure,
        CryptoError::SecretKeyMalformed(""),
    ]
    .map(|error| error.code());
    assert_eq!(
        codes,
        [
            "KW-1005", "KW-8001", "KW-8002", "KW-8003", "KW-8004", "KW-8005", "KW-8006"
        ]
    );
}

/// The built-in table, written out independently of the code.
fn expected_status(suite: Suite, purpose: Purpose) -> Status {
    match (suite.id(), purpose.name()) {
        ("SLH-DSA-SHA2-192s", "identity-recovery") => Status::Preferred,
        ("SLH-DSA-SHA2-192s", _) | (_, "identity-recovery") => Status::Forbidden,
        ("id-MLDSA87-ECDSA-P384-SHA512", _) => Status::Preferred,
        _ => Status::Allowed,
    }
}

#[test]
fn every_status_and_action() {
    // status, sign, New, History. VouchedHistory depends on the built-in status only.
    let table = [
        (Status::Preferred, [true, true, true]),
        (Status::Allowed, [true, true, true]),
        (Status::HistoryOnly, [false, false, true]),
        (Status::Forbidden, [false, false, false]),
    ];
    for suite in Suite::ALL {
        for purpose in Purpose::ALL {
            let builtin = expected_status(suite, purpose);
            assert_eq!(Policy::builtin().status(suite, purpose), builtin);
            for (status, [signing, new, history]) in table {
                if status > builtin {
                    continue;
                }
                let policy = Policy::with_tightenings(&[Tightening {
                    suite,
                    purpose: Some(purpose),
                    status,
                }]);
                assert_eq!(policy.status(suite, purpose), status);
                let denied = Err(CryptoError::NotPermitted { suite, purpose });
                let expect = |allowed| if allowed { Ok(()) } else { denied };
                let check = |usage| policy.check_verify(suite, purpose, usage);
                assert_eq!(policy.check_sign(suite, purpose), expect(signing));
                assert_eq!(check(Usage::New), expect(new));
                assert_eq!(check(Usage::History), expect(history));
                let identity = purpose.name().starts_with("identity-");
                let vouched = identity && builtin != Status::Forbidden;
                assert_eq!(check(Usage::VouchedHistory), expect(vouched));
            }
        }
    }
}

#[test]
fn tightening_only_lowers() {
    let suite = Suite::MlDsa65Ed25519;
    let purpose = Purpose::CapabilityIssue;
    let item = |status| Tightening {
        suite,
        purpose: Some(purpose),
        status,
    };
    let mut policy = Policy::builtin();
    assert!(!policy.tighten(&item(Status::Preferred)), "cannot raise");
    assert_eq!(policy, Policy::builtin());
    assert!(policy.tighten(&item(Status::HistoryOnly)));
    assert!(!policy.tighten(&item(Status::Allowed)), "cannot undo");
    assert_eq!(policy.status(suite, purpose), Status::HistoryOnly);
    assert!(policy.tighten(&Tightening::forbid(suite, None)));
    for purpose in Purpose::ALL {
        assert_eq!(policy.status(suite, purpose), Status::Forbidden);
        let other = Suite::MlDsa87EcdsaP384;
        assert_eq!(
            policy.status(other, purpose),
            expected_status(other, purpose)
        );
    }
    let forbidden = Tightening::forbid(Suite::SlhDsaSha2_192s, Some(purpose));
    assert!(!policy.tighten(&forbidden), "already forbidden");

    let json = serde_json::json!({"suite": suite.id(), "purpose": null, "status": "forbidden"});
    let parsed: Tightening = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(parsed, Tightening::forbid(suite, None));
    assert_eq!(serde_json::to_value(parsed).unwrap(), json);
}

/// A record that lost its purpose must not become a restriction of every purpose.
#[test]
fn a_tightening_without_a_member_is_refused() {
    let complete = serde_json::json!({
        "suite": "SLH-DSA-SHA2-192s", "purpose": "identity-recovery", "status": "forbidden",
    });
    assert!(serde_json::from_value::<Tightening>(complete.clone()).is_ok());
    for member in ["suite", "purpose", "status"] {
        let mut json = complete.clone();
        json.as_object_mut().unwrap().remove(member);
        let error = serde_json::from_value::<Tightening>(json).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("missing field `{member}`"))
        );
    }
}

/// A lattice or curve key never acts as recovery root, nor the recovery suite as anything else,
/// under any usage. The literal list of the only pairs that `VouchedHistory` permits.
#[test]
fn vouched_history_needs_a_pair_that_could_ever_sign() {
    let mut permitted = Vec::new();
    for policy in [
        Policy::builtin(),
        Policy::with_tightenings(&Suite::ALL.map(|suite| Tightening::forbid(suite, None))),
    ] {
        for suite in Suite::ALL {
            for purpose in Purpose::ALL {
                match policy.check_verify(suite, purpose, Usage::VouchedHistory) {
                    Ok(()) => permitted.push((suite.id(), purpose.name())),
                    Err(error) => assert_eq!(error.code(), "KW-8002"),
                }
            }
        }
    }
    let once = [
        ("id-MLDSA87-ECDSA-P384-SHA512", "identity-control"),
        (
            "id-MLDSA87-ECDSA-P384-SHA512",
            "identity-proof-of-possession",
        ),
        ("id-MLDSA65-Ed25519-SHA512", "identity-control"),
        ("id-MLDSA65-Ed25519-SHA512", "identity-proof-of-possession"),
        ("SLH-DSA-SHA2-192s", "identity-recovery"),
    ];
    assert_eq!(
        permitted,
        [once, once].concat(),
        "the same after a tightening"
    );
}

#[test]
fn committed_policy_file_is_current() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/crypto-policy.json"
    );
    let committed = std::fs::read_to_string(path).unwrap();
    assert!(
        committed == Policy::builtin().to_json(),
        "run `cargo run -p kw-crypto --example write_policy`"
    );
    let json: serde_json::Value = serde_json::from_str(&committed).unwrap();
    assert_eq!(json["format"], "kw-crypto-policy/1");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 24);
    let vouched = |entry: &&serde_json::Value| entry["verify_vouched_history"] == true;
    assert_eq!(entries.iter().filter(vouched).count(), 5);
    let forbid = Tightening::forbid(Suite::MlDsa65Ed25519, None);
    assert_ne!(Policy::with_tightenings(&[forbid]).to_json(), committed);
}

#[test]
fn signatures_are_bound_to_purpose_key_and_suite() {
    let policy = Policy::builtin();
    let keys = COMPOSITES.map(|suite| SecretKey::generate(suite).unwrap());
    let purposes: Vec<_> = Purpose::ALL
        .into_iter()
        .filter(|p| *p != Purpose::IdentityRecovery)
        .collect();
    for key in &keys {
        for purpose in &purposes {
            let signature = sign(key, *purpose, b"message", &policy).unwrap();
            for other in &purposes {
                let result = verify(
                    key.public_key(),
                    *other,
                    b"message",
                    &signature,
                    &policy,
                    Usage::New,
                );
                let expected = if other == purpose {
                    Ok(())
                } else {
                    Err(CryptoError::SignatureInvalid)
                };
                assert_eq!(result, expected, "{purpose} as {other}");
            }
            for other in keys.iter().filter(|other| other.suite() != key.suite()) {
                let public = other.public_key();
                let result = verify(
                    public,
                    *purpose,
                    b"message",
                    &signature,
                    &policy,
                    Usage::New,
                );
                assert_eq!(result, Err(CryptoError::SignatureInvalid), "cross-suite");
            }
            assert_ne!(
                signature,
                sign(key, *purpose, b"message", &policy).unwrap(),
                "hedged"
            );
        }
    }
}

#[test]
fn policy_is_enforced_by_sign_and_verify() {
    let builtin = Policy::builtin();
    let key = SecretKey::generate(Suite::MlDsa65Ed25519).unwrap();
    let recovery = SecretKey::generate(Suite::SlhDsaSha2_192s).unwrap();
    for (key, purpose) in [
        (&key, Purpose::IdentityRecovery),
        (&recovery, Purpose::IdentityControl),
    ] {
        assert_eq!(
            sign(key, purpose, b"m", &builtin).unwrap_err().code(),
            "KW-8002"
        );
        let result = verify(key.public_key(), purpose, b"m", b"", &builtin, Usage::New);
        assert_eq!(result.unwrap_err().code(), "KW-8002");
    }

    let forbidden = Policy::with_tightenings(&[Tightening::forbid(key.suite(), None)]);
    let purpose = Purpose::IdentityControl;
    let signature = sign(&key, purpose, b"m", &builtin).unwrap();
    assert_eq!(
        sign(&key, purpose, b"m", &forbidden).unwrap_err().code(),
        "KW-8002"
    );
    let check = |message: &[u8], usage| {
        verify(
            key.public_key(),
            purpose,
            message,
            &signature,
            &forbidden,
            usage,
        )
        .map_err(|error| error.code())
    };
    assert_eq!(check(b"m", Usage::New), Err("KW-8002"));
    assert_eq!(check(b"m", Usage::History), Err("KW-8002"));
    assert_eq!(check(b"m", Usage::VouchedHistory), Ok(()));
    assert_eq!(
        check(b"n", Usage::VouchedHistory),
        Err("KW-1005"),
        "still a real check"
    );

    // Not an escape hatch for artifacts.
    let purpose = Purpose::CapabilityIssue;
    let signature = sign(&key, purpose, b"m", &builtin).unwrap();
    let usage = Usage::VouchedHistory;
    let result = verify(
        key.public_key(),
        purpose,
        b"m",
        &signature,
        &forbidden,
        usage,
    );
    assert_eq!(result.unwrap_err().code(), "KW-8002");
}

#[test]
fn key_ids_and_component_digests() {
    for key in COMPOSITES.map(|suite| SecretKey::generate(suite).unwrap()) {
        let public = key.public_key();
        let mut input = format!("koinoweave/2/key-id\n{}\n", public.suite().id()).into_bytes();
        input.extend_from_slice(public.as_bytes());
        let id = public.key_id();
        assert_eq!(
            id.as_str(),
            format!("kwk2-{}", hex::encode(Sha256::digest(&input)))
        );
        assert_eq!(KeyId::parse(id.as_str()), Ok(id.clone()));
        assert_eq!(public.check_claim(public.suite(), id.as_str()), Ok(()));
        for (suite, id) in [
            (Suite::SlhDsaSha2_192s, id.as_str()),
            (public.suite(), "kwk2-"),
            (public.suite(), &id.as_str().to_uppercase()),
        ] {
            assert_eq!(public.check_claim(suite, id).unwrap_err().code(), "KW-8004");
        }
        let split = if public.suite() == Suite::MlDsa65Ed25519 {
            1952
        } else {
            2592
        };
        let (pq, trad) = public.as_bytes().split_at(split);
        let expected = [pq, trad].map(|part| {
            hex::encode(Sha256::digest(
                [b"koinoweave/2/key-component\n", part].concat(),
            ))
        });
        assert_eq!(public.component_digests(), expected);
        assert_eq!(
            format!("{public:?}"),
            format!("PublicKey({}, {id})", public.suite())
        );
    }
    let slh = PublicKey::new(Suite::SlhDsaSha2_192s, &[7; 48]).unwrap();
    assert_eq!(slh.component_digests().len(), 1);
    for bad in ["", "kwk2-", "kwk1-00", &format!("kwk2-{}", "A".repeat(64))] {
        assert!(KeyId::parse(bad).is_err());
    }
}

#[test]
fn verify_never_panics_on_random_signatures() {
    let policy = Policy::builtin();
    let slh = PublicKey::new(Suite::SlhDsaSha2_192s, &[7; 48]).unwrap();
    let keys = COMPOSITES.map(|suite| SecretKey::generate(suite).unwrap());
    let cases = [
        (keys[0].public_key(), Purpose::ReceiptExecute),
        (keys[1].public_key(), Purpose::ReceiptExecute),
        (&slh, Purpose::IdentityRecovery),
    ];
    for (key, purpose) in cases {
        for length in (0..64).chain(key.suite().signature_len()) {
            let mut signature = vec![0; length];
            rng::fill(&mut signature).unwrap();
            let result = verify(key, purpose, b"m", &signature, &policy, Usage::New);
            assert_eq!(result, Err(CryptoError::SignatureInvalid));
        }
    }
}

/// Wire compatibility with the messages and key ids used by `weave-record/1` producers.
#[test]
fn weave_signatures() {
    use ed25519_dalek::Signer as _;
    let seed = rng::array::<32>().unwrap();
    let key = WrSecretKey::from_secret_bytes(seed.as_slice()).unwrap();
    let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = *key.public_key();
    assert_eq!(public.as_bytes(), &dalek.verifying_key().to_bytes());
    let id = hex::encode(&Sha256::digest(public.as_bytes())[..16]);
    assert_eq!(public.key_id().as_str(), format!("ed25519:{id}"));
    assert_eq!(*key.to_secret_bytes(), seed.to_vec());
    assert_eq!(
        format!("{key:?}"),
        format!("WrSecretKey(ed25519:{id}, <redacted>)")
    );

    let digest: [u8; 32] = Sha256::digest(b"record").into();
    let text = format!("sha256:{}", hex::encode(digest));
    assert_eq!(weave::parse_digest(&text), Some(digest));
    for bad in [
        "",
        "sha256:",
        &text.to_uppercase(),
        &text[7..],
        &format!("{text}0"),
    ] {
        assert_eq!(weave::parse_digest(bad), None);
    }
    let upper = format!("sha256:{}", hex::encode_upper(digest));
    assert_eq!(weave::parse_digest(&upper), None);

    let record = key.sign_record(&digest).unwrap();
    let manifest = key.sign_manifest(&digest).unwrap();
    let binding = key.sign_binding(b"{}").unwrap();
    let expect = |message: String| dalek.sign(message.as_bytes()).to_bytes();
    assert_eq!(record, expect(format!("weave-record/1/sig\n{text}")));
    assert_eq!(manifest, expect(format!("weave-record/1/manifest\n{text}")));
    assert_eq!(
        binding,
        expect("koinoweave/2/interop-key-binding\n{}".to_owned())
    );

    public.verify_record("ed25519", &digest, &record).unwrap();
    public
        .verify_manifest("ed25519", &digest, &manifest)
        .unwrap();
    public.verify_binding(b"{}", &binding).unwrap();
    for alg in ["", "Ed25519", "ml-dsa-65", "ed25519 "] {
        assert_eq!(
            public
                .verify_record(alg, &digest, &record)
                .unwrap_err()
                .code(),
            "KW-1005"
        );
        assert!(public.verify_manifest(alg, &digest, &manifest).is_err());
    }
    assert!(public.verify_record("ed25519", &digest, &manifest).is_err());
    assert!(public.verify_manifest("ed25519", &digest, &record).is_err());
    assert!(public.verify_binding(text.as_bytes(), &record).is_err());
    assert!(public.verify_binding(b"{ }", &binding).is_err());
    assert!(public.verify_record("ed25519", &[0; 32], &record).is_err());
    for length in 0..130 {
        let garbage = vec![length as u8; length];
        assert!(public.verify_record("ed25519", &digest, &garbage).is_err());
        assert_eq!(
            WrSecretKey::from_secret_bytes(&garbage).is_ok(),
            length == 32
        );
        if length != 32 {
            assert_eq!(
                WrPublicKey::from_bytes(&garbage).unwrap_err().code(),
                "KW-8003"
            );
        }
    }
    let other = WrSecretKey::generate().unwrap();
    assert!(
        other
            .public_key()
            .verify_record("ed25519", &digest, &record)
            .is_err()
    );
}

#[test]
fn sealing() {
    let key = AeadKey::generate().unwrap();
    let nonce = Nonce::generate().unwrap();
    let bytes = *nonce.as_bytes();
    let sealed = aead::seal(&key, nonce, b"header", b"secret").unwrap();
    assert_eq!(sealed.len(), 6 + aead::TAG_LEN);
    let imported = AeadKey::from_secret_bytes(&key.to_secret_bytes()).unwrap();
    assert_eq!(
        *aead::open(&imported, &bytes, b"header", &sealed).unwrap(),
        b"secret"
    );

    let failed = |key: &AeadKey, nonce: &[u8; 24], aad: &[u8], sealed: &[u8]| {
        aead::open(key, nonce, aad, sealed).unwrap_err() == AeadError::Open
    };
    assert!(failed(&key, &bytes, b"Header", &sealed));
    assert!(failed(&key, &[0; 24], b"header", &sealed));
    assert!(failed(
        &AeadKey::generate().unwrap(),
        &bytes,
        b"header",
        &sealed
    ));
    for index in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert!(failed(&key, &bytes, b"header", &changed));
        assert!(failed(&key, &bytes, b"header", &sealed[..index]));
    }
    assert_ne!(
        Nonce::generate().unwrap().as_bytes(),
        Nonce::generate().unwrap().as_bytes()
    );
    assert_eq!(
        AeadKey::from_secret_bytes(&[0; 31]).unwrap_err().code(),
        "KW-8006"
    );
    assert_eq!(format!("{key:?}"), "AeadKey(<redacted>)");
}

#[test]
fn kdf_bounds() {
    let default = KdfParams::default();
    assert_eq!((default.m_kib(), default.t(), default.p()), (65536, 3, 4));
    for (m, t, p, valid) in [
        (65536, 3, 1, true),
        (524_288, 8, 4, true),
        (65535, 3, 4, false),
        (524_289, 3, 4, false),
        (65536, 2, 4, false),
        (65536, 9, 4, false),
        (65536, 3, 0, false),
        (65536, 3, 5, false),
        (u32::MAX, u32::MAX, u32::MAX, false),
    ] {
        let result = KdfParams::new(m, t, p);
        assert_eq!(result.is_ok(), valid, "{m} {t} {p}");
        assert!(valid || result == Err(KdfError::Parameters));
    }
}

#[test]
fn uuid_v4_form() {
    let ids: BTreeSet<_> = (0..200).map(|_| rng::uuid_v4().unwrap()).collect();
    assert_eq!(ids.len(), 200);
    for id in ids {
        let groups: Vec<_> = id.split('-').map(str::len).collect();
        assert_eq!(groups, [8, 4, 4, 4, 12]);
        assert!(
            id.bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
        );
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }
}
