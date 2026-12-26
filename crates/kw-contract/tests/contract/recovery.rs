// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

use crate::support::*;
use kw_contract::*;
use kw_crypto::kdf::KdfParams;
use serde_json::{Value, json};

const PASSPHRASE: &str = "zwölf Zeichen!";

#[test]
fn recovery_file() {
    let w = world();
    let (chain, recovery) = (&w.issuer.chain, &w.issuer.recovery);
    let seal =
        |key, passphrase: &str| seal_recovery_file(chain, key, passphrase, KdfParams::default());
    assert_eq!(code_of(seal(recovery, "elf Zeichen")), "KW-1001");
    let bytes = seal(recovery, PASSPHRASE).unwrap();
    let opened = open_recovery_file(&bytes, PASSPHRASE).unwrap();
    assert_eq!(opened.recovery_key.public_key(), recovery.public_key());
    assert_eq!(opened.chain, *chain);
    let text = String::from_utf8(bytes.clone()).unwrap();
    let secret = recovery.to_secret_bytes();
    let hidden = encode(&secret[..24]);
    assert!(!text.contains(hidden.as_str().unwrap()));

    // Wrong keys are found before anything is returned.
    assert_eq!(code_of(seal(&w.executor.recovery, PASSPHRASE)), "KW-8004");
    assert_eq!(code_of(seal(&w.issuer.key, PASSPHRASE)), "KW-8004");

    let changed = |change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        change(&mut value);
        code_of(open_recovery_file(
            &serde_json::to_vec(&value).unwrap(),
            PASSPHRASE,
        ))
    };
    assert_eq!(
        code_of(open_recovery_file(&bytes, "another phrase")),
        "KW-4004"
    );
    assert_eq!(changed(&|_| {}), "VALID");
    assert_eq!(
        changed(&|v| v["identity_id"] = json!(w.executor.id())),
        "KW-4004"
    );
    assert_eq!(changed(&|v| v["kdf"]["t"] = json!(4)), "KW-4004");
    assert_eq!(
        changed(&|v| v["chain"][0]["issued_at"] = json!("2026-01-01T00:00:01Z")),
        "KW-4004"
    );

    // Refused before any key derivation.
    assert_eq!(
        changed(&|v| v["format"] = json!("kw-recovery-key/2")),
        "KW-1002"
    );
    let bad: [&dyn Fn(&mut Value); 13] = [
        &|v| v["format"] = json!(1),
        &|v| v["kdf"]["m_kib"] = json!(65_535),
        &|v| v["kdf"]["m_kib"] = json!(524_289),
        &|v| v["kdf"]["t"] = json!(2),
        &|v| v["kdf"]["t"] = json!(9),
        &|v| v["kdf"]["p"] = json!(0),
        &|v| v["kdf"]["p"] = json!(5),
        &|v| v["kdf"]["alg"] = json!("argon2i"),
        &|v| v["kdf"]["salt"] = json!("AAAA"),
        &|v| v["aead"] = json!("aes-256-gcm"),
        &|v| v["suite"] = json!("id-MLDSA65-Ed25519-SHA512"),
        &|v| v["chain"] = json!([]),
        &|v| v["extra"] = json!(1),
    ];
    for change in bad {
        assert_eq!(changed(change), "KW-1001");
    }
    assert_eq!(code_of(open_recovery_file(b"[]", PASSPHRASE)), "KW-1001");
}

/// A later `rotate` is not part of the file: the chain ends at the last recovery-signed record.
#[test]
fn the_chain_ends_at_the_recovery_base() {
    let w = world();
    let mut chain = w.executor.chain.clone();
    let rotate = chain
        .rotate(
            &w.executor.key,
            &new_key(SMALL),
            &OPERATIONAL_PURPOSES,
            time("2026-07-01T00:00:00Z"),
            time("2026-06-01T00:00:00Z"),
            &w.policy,
        )
        .unwrap();
    add(&mut chain, &rotate);
    let bytes = seal_recovery_file(
        &chain,
        &w.executor.recovery,
        PASSPHRASE,
        KdfParams::default(),
    )
    .unwrap();
    let opened = open_recovery_file(&bytes, PASSPHRASE).unwrap();
    assert_eq!(opened.chain, w.executor.chain);
    let empty = IdentityChain::new(w.executor.id().clone());
    let params = KdfParams::default();
    let sealed = seal_recovery_file(&empty, &w.executor.recovery, PASSPHRASE, params);
    assert_eq!(code_of(sealed), "KW-8007");
}
