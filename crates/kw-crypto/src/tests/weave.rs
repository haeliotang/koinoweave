// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The strict encoding rule for signatures by weave keys, on every kind of message.

use super::Prng;
use crate::backend::{AwsLc, Backend as _, TradAlg};
use crate::error::Result;
use crate::weave::WrSecretKey;
use curve25519_dalek::Scalar;
use sha2::{Digest as _, Sha512};

const DIGEST: [u8; 32] = [0xab; 32];

type Verify<'a> = &'a dyn Fn(&[u8]) -> Result<()>;

/// Calls `check` with the signed bytes, a good signature and the public verification function.
fn for_each_message(key: &WrSecretKey, check: impl Fn(Vec<u8>, [u8; 64], Verify)) {
    let public = key.public_key();
    let digest = format!("sha256:{}", "ab".repeat(32));
    check(
        format!("weave-record/1/sig\n{digest}").into_bytes(),
        key.sign_record(&DIGEST).unwrap(),
        &|signature| public.verify_record("ed25519", &DIGEST, signature),
    );
    check(
        format!("weave-record/1/manifest\n{digest}").into_bytes(),
        key.sign_manifest(&DIGEST).unwrap(),
        &|signature| public.verify_manifest("ed25519", &DIGEST, signature),
    );
    check(
        b"koinoweave/2/interop-key-binding\n{}".to_vec(),
        key.sign_binding(b"{}").unwrap(),
        &|signature| public.verify_binding(b"{}", signature),
    );
}

#[test]
fn small_order_r_is_refused_although_the_backend_accepts_it() {
    let seed: [u8; 32] = Prng::new("weave small order R").array();
    let key = WrSecretKey::from_secret_bytes(&seed).unwrap();
    let a = ed25519_dalek::SigningKey::from_bytes(&seed).to_scalar();
    for_each_message(&key, |message, good, verify| {
        verify(&good).unwrap();
        // R = identity, S = H(R, A, M) * a satisfies the verification equation.
        let mut r = [0; 32];
        r[0] = 1;
        let hash = Sha512::new()
            .chain_update(r)
            .chain_update(key.public_key().as_bytes())
            .chain_update(&message)
            .finalize();
        let s = Scalar::from_bytes_mod_order_wide(&hash.into()) * a;
        let forged = [r, s.to_bytes()].concat();
        AwsLc::trad_verify(
            TradAlg::Ed25519,
            key.public_key().as_bytes(),
            &message,
            &forged,
        )
        .expect("the raw backend accepts it, which is why the rule exists");
        assert_eq!(verify(&forged).unwrap_err().code(), "KW-1005");
    });
}

#[test]
fn s_not_below_the_order_is_refused() {
    let seed: [u8; 32] = Prng::new("weave S + L").array();
    let key = WrSecretKey::from_secret_bytes(&seed).unwrap();
    let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let order = order.unwrap();
    for_each_message(&key, |_, mut signature, verify| {
        verify(&signature).unwrap();
        let mut carry = 0;
        for (byte, add) in signature[32..].iter_mut().zip(&order) {
            let sum = u16::from(*byte) + u16::from(*add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(verify(&signature).unwrap_err().code(), "KW-1005");
    });
}
