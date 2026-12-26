// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Argon2id and XChaCha20-Poly1305 known answers.

use crate::aead::{AeadError, AeadKey, open, seal_raw};
use crate::kdf::{self, KdfParams};

/// RFC 9106 section 5.3. It uses a secret and associated data, which `kdf` does not offer, so
/// this checks the library; the next test checks our wrapper.
#[test]
fn rfc9106_argon2id() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[4; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let argon2 =
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut tag = [0; 32];
    argon2
        .hash_password_into(&[1; 32], &[2; 16], &mut tag)
        .unwrap();
    assert_eq!(
        hex::encode(tag),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}

/// Expected value from the OpenSSL 3 command line, an independent implementation:
/// `openssl kdf -keylen 32 -kdfopt pass:'correct horse battery' -kdfopt hexsalt:000102..0f
/// -kdfopt memcost:65536 -kdfopt iter:3 -kdfopt lanes:4 -kdfopt threads:1 ARGON2ID`
#[test]
fn default_parameters_match_openssl() {
    let salt = std::array::from_fn(|index| index as u8);
    let key = kdf::derive(b"correct horse battery", &salt, KdfParams::default()).unwrap();
    assert_eq!(
        hex::encode(&*key.to_secret_bytes()),
        "5995fc5ddabdb7f10fae2ad796270c269821d70b0efb8fb60262a81f1b6f0eb8"
    );
}

/// draft-irtf-cfrg-xchacha-03 appendix A.3.1.
#[test]
fn xchacha20_poly1305_draft_vector() {
    let key: Vec<u8> = (0x80..=0x9f).collect();
    let key = AeadKey::from_secret_bytes(&key).unwrap();
    let nonce = std::array::from_fn(|index| 0x40 + index as u8);
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
                      for the future, sunscreen would be it.";
    let sealed = seal_raw(&key, &nonce, &aad, plaintext).unwrap();
    assert_eq!(sealed.len(), plaintext.len() + 16);
    // The tag authenticates the whole ciphertext.
    assert_eq!(
        hex::encode(&sealed[plaintext.len()..]),
        "c0875924c1c7987947deafd8780acf49"
    );
    assert_eq!(
        hex::encode(&sealed[..16]),
        "bd6d179d3e83d43b9576579493c0e939"
    );
    assert_eq!(*open(&key, &nonce, &aad, &sealed).unwrap(), plaintext);
    assert_eq!(
        open(&key, &nonce, b"", &sealed).unwrap_err(),
        AeadError::Open
    );
}
