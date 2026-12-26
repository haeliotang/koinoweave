// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Secrets must not stay behind on the stack of a finished call.
//!
//! Each operation runs on a thread whose stack is memory of the test, which is searched for the
//! secret after the thread has ended.
#![cfg(unix)]

use kw_crypto::aead::{self, AeadKey, Nonce};
use kw_crypto::kdf::{self, KdfParams};
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Policy, Purpose, SecretKey, Suite, sign};
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr;

const STACK: usize = 4 << 20;

unsafe extern "C" {
    // POSIX; the libc crate does not declare it for Apple targets.
    fn pthread_attr_setstack(
        attributes: *mut libc::pthread_attr_t,
        lowest: *mut c_void,
        size: usize,
    ) -> i32;
}

extern "C" fn enter(argument: *mut c_void) -> *mut c_void {
    // SAFETY: `argument` is the pointer to `operation` in `residue`, which outlives the thread.
    let operation = unsafe { &mut *argument.cast::<&mut dyn FnMut()>() };
    operation();
    ptr::null_mut()
}

/// How often each secret is on the stack after `operation` has returned.
fn residue<const N: usize>(secrets: [&[u8]; N], mut operation: impl FnMut()) -> [usize; N] {
    let mut operation: &mut dyn FnMut() = &mut operation;
    // SAFETY: plain use of mmap and pthreads. The mapping is page aligned, is used by nothing but
    // the one thread, and is read only after that thread was joined.
    let stack = unsafe {
        let stack = libc::mmap(
            ptr::null_mut(),
            STACK,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        );
        assert_ne!(stack, libc::MAP_FAILED);
        let mut attributes = std::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&mut attributes), 0);
        assert_eq!(pthread_attr_setstack(&mut attributes, stack, STACK), 0);
        let mut thread = std::mem::zeroed();
        let argument = ptr::from_mut(&mut operation).cast();
        assert_eq!(
            libc::pthread_create(&mut thread, &attributes, enter, argument),
            0
        );
        assert_eq!(libc::pthread_join(thread, ptr::null_mut()), 0);
        libc::pthread_attr_destroy(&mut attributes);
        let copy = std::slice::from_raw_parts(stack.cast::<u8>(), STACK).to_vec();
        libc::munmap(stack, STACK);
        copy
    };
    secrets.map(|secret| stack.windows(secret.len()).filter(|w| *w == secret).count())
}

#[test]
fn the_search_finds_a_secret() {
    let secret: Vec<u8> = (1..=32).collect();
    // Many copies, because leaving the thread overwrites the first frames.
    let found = residue([&secret], || {
        let mut copies = [[0; 32]; 1024];
        for copy in &mut copies {
            copy.copy_from_slice(&secret);
        }
        black_box(&copies);
    });
    assert_ne!(found, [0]);
}

#[test]
fn sealing_keys_and_passphrases() {
    let passphrase = b"correct horse battery staple".to_vec();
    let salt = [7; 16];
    let derive = || kdf::derive(&passphrase, &salt, KdfParams::default()).unwrap();
    let key = derive().to_secret_bytes();
    let found = residue([&key, &passphrase], || drop(black_box(derive())));
    assert_eq!(found, [0, 0], "derive");
    let found = residue([&key], || {
        let key = AeadKey::from_secret_bytes(&key).unwrap();
        let nonce = Nonce::generate().unwrap();
        let header = *nonce.as_bytes();
        let sealed = aead::seal(&key, nonce, b"", b"secret").unwrap();
        aead::open(&key, &header, b"", &sealed).unwrap();
    });
    assert_eq!(found, [0], "import, seal, open");
}

#[test]
fn weave_and_composite_keys() {
    let seed = kw_crypto::rng::array::<32>().unwrap();
    let found = residue([&seed[..]], || {
        let key = WrSecretKey::from_secret_bytes(&seed[..]).unwrap();
        key.sign_record(&[0; 32]).unwrap();
    });
    assert_eq!(found, [0], "weave");
    for suite in [Suite::MlDsa87EcdsaP384, Suite::MlDsa65Ed25519] {
        let secret = SecretKey::generate(suite).unwrap().to_secret_bytes();
        let trad = match suite {
            Suite::MlDsa87EcdsaP384 => &secret[39..87],
            _ => &secret[32..],
        };
        let found = residue([&secret[..32], trad], || {
            let key = SecretKey::from_secret_bytes(suite, &secret).unwrap();
            sign(&key, Purpose::ReceiptExecute, b"m", &Policy::builtin()).unwrap();
        });
        assert_eq!(found, [0, 0], "{suite}");
    }
}

#[test]
fn recovery_key() {
    let suite = Suite::SlhDsaSha2_192s;
    let secret = SecretKey::generate(suite).unwrap().to_secret_bytes();
    let (seed, prf) = (&secret[..24], &secret[24..48]);
    let import = || SecretKey::from_secret_bytes(suite, &secret).unwrap();
    let found = residue([seed, prf], || drop(black_box(import())));
    assert_eq!(found, [0, 0], "import");
    let key = import();
    let found = residue([seed, prf], || {
        sign(&key, Purpose::IdentityRecovery, b"m", &Policy::builtin()).unwrap();
    });
    assert_eq!(found, [0, 0], "sign");
}
