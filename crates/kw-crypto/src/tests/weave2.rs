// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Signing for `weave-record/2`. That the external verifier accepts it is tested in
//! `kw-weave-intake`.

use crate::backend::AwsLc;
use crate::weave2::*;
use crate::{composite, slh};
use sha2::{Digest as _, Sha384, Sha512};

/// The worked values of appendix A of the format.
const KEY: &str = "mldsa65-ed25519-sha512:249098e1c54f18425c93642307835d9e00f45e71175858dbe372b649aff5959ab150fead3ee19d17c49dee3c2f02d40c";
const DIGEST: &str = "sha384:1b458936b0e4dcb0024d850702c2f01ed12e928d4201b20ba104e17f1c0b9962507b68c1265645f945a6094643b27753";

fn identity() -> String {
    format!("weave-id:{}", "0".repeat(64))
}

#[test]
fn worked_values_of_the_specification() {
    assert_eq!(key_id(Weave2Suite::Composite, &[0; 1984]), KEY);
    assert_eq!(
        key_id(Weave2Suite::SlhDsa, &[0; 48]),
        "slhdsa-sha2-192s:d3827b8440b33ff382d9e85f275f92d02e2ddcde6596465e989a03f3ae757700a794b94e521bd7809b3c96b3f8e51637"
    );
    let purpose = Weave2Purpose::Record { event: DIGEST };
    let m = message(Weave2Suite::Composite, KEY, purpose, &identity(), DIGEST).unwrap();
    assert_eq!(m.len(), 456);
    assert_eq!(
        hex::encode(Sha512::digest(&m)),
        "f3834f2f38f3387a3a642cfed1c279ece2082fb18615c3a971a6e54f1ba3627d20e1159d89cc26f3868f7cb0bd55fe2d03d8584eefac4d49b6884084db5b93a7"
    );
    let suite = Weave2Suite::Composite.kw().composite().unwrap();
    let representative = composite::message_representative(suite, &m, b"").unwrap();
    assert_eq!(representative.len(), 127);
    assert_eq!(
        hex::encode(Sha384::digest(&representative)),
        "db3bfca6403069fe88ebdfdaad93ec6ed7e7d6f18fedc84647c0dbeae5a4de8af9c615cbb6c57a33e1e0fc331a9a39e8"
    );
}

/// Each signature verifies for its own statement and for no other purpose, and a KW check of
/// the same key and message refuses it.
#[test]
fn signatures_are_bound_to_the_statement() {
    for suite in [Weave2Suite::Composite, Weave2Suite::SlhDsa] {
        let key = Weave2SecretKey::generate(suite).unwrap();
        let purpose = Weave2Purpose::Record { event: DIGEST };
        let signature = key.sign(purpose, &identity(), DIGEST).unwrap();
        let verifies = |purpose, context: &[u8]| {
            let m = message(suite, &key.key_id(), purpose, &identity(), DIGEST).unwrap();
            match suite.kw().composite() {
                Some(c) => composite::verify::<AwsLc>(
                    c,
                    key.public_bytes(),
                    &m,
                    if context.is_empty() { b"" } else { context },
                    &signature,
                ),
                None => slh::verify(
                    key.public_bytes(),
                    &m,
                    if context.is_empty() {
                        SLH_CONTEXT
                    } else {
                        context
                    },
                    &signature,
                ),
            }
            .is_ok()
        };
        assert!(verifies(purpose, b""));
        assert!(!verifies(Weave2Purpose::Manifest { event: DIGEST }, b""));
        assert!(!verifies(Weave2Purpose::IdentityEvent, b""));
        for kw in crate::Purpose::ALL {
            assert!(!verifies(purpose, kw.context().as_bytes()));
        }
    }
}

#[test]
fn malformed_statements_are_not_signed() {
    let key = Weave2SecretKey::generate(Weave2Suite::Composite).unwrap();
    let id = identity();
    for (purpose, identity, digest) in [
        (Weave2Purpose::IdentityEvent, id.as_str(), "sha384:00"),
        (Weave2Purpose::IdentityEvent, "weave-id:00", DIGEST),
        (Weave2Purpose::Record { event: "-" }, id.as_str(), DIGEST),
        (
            Weave2Purpose::Manifest { event: "x\ny" },
            id.as_str(),
            DIGEST,
        ),
    ] {
        assert!(key.sign(purpose, identity, digest).is_err());
    }
    assert!(Weave2Suite::from_id("ed25519").is_err());
}

#[test]
fn debug_shows_no_secret() {
    let key = Weave2SecretKey::generate(Weave2Suite::Composite).unwrap();
    let shown = format!("{key:?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(&hex::encode(&key.to_secret_bytes()[..8])));
}
