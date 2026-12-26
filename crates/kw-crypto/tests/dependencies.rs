// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! What Cargo.toml and `.cargo/config.toml` promise about the libraries below this crate.

/// The versions of a package in the workspace's Cargo.lock.
fn locked(name: &str) -> Vec<String> {
    let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let lock = std::fs::read_to_string(lock).unwrap();
    lock.split("[[package]]")
        .filter(|package| package.contains(&format!("\nname = \"{name}\"\n")))
        .filter_map(|package| package.split("\nversion = \"").nth(1)?.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// kw-crypto switches on `zeroize` in the crates with which argon2 and slh-dsa hash secrets. A
/// second version of one of them would not get the feature.
#[test]
fn the_zeroize_features_reach_every_hash_of_a_secret() {
    for (name, prefix) in [("blake2", "0.11."), ("hmac", "0.13.")] {
        let versions = locked(name);
        assert!(
            versions.len() == 1 && versions[0].starts_with(prefix),
            "{name} {versions:?}"
        );
    }
    // 0.10 is our own direct dependency, for public data.
    let mut sha2 = locked("sha2");
    sha2.retain(|version| !version.starts_with("0.10."));
    assert!(
        sha2.len() == 1 && sha2[0].starts_with("0.11."),
        "sha2 {sha2:?}"
    );
}

/// The C library behind the signatures is the source pinned in Cargo.lock, not an AWS-LC that
/// happens to be installed on the build machine.
///
/// Bundled builds prefix every symbol with the version of aws-lc-sys; an installed library has
/// plain names. The test program contains its symbol table.
#[cfg(unix)]
#[test]
fn the_pinned_source_is_linked() {
    assert_eq!(
        option_env!("AWS_LC_SYS_USE_SYSTEM"),
        Some("0"),
        "build inside the repository, or set the variable"
    );
    // Link the backend in.
    kw_crypto::SecretKey::generate(kw_crypto::Suite::MlDsa65Ed25519).unwrap();

    let versions = locked("aws-lc-sys");
    let [version] = versions.as_slice() else {
        panic!("aws-lc-sys {versions:?}");
    };

    let program = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let count = |name: &str| {
        let found = |window: &&[u8]| *window == name.as_bytes();
        program.windows(name.len()).filter(found).count()
    };
    let prefix = format!("aws_lc_{}_", version.replace('.', "_"));
    assert!(count(&prefix) > 100, "no symbols with prefix {prefix}");
    let versioned: usize = (0..10).map(|digit| count(&format!("aws_lc_{digit}"))).sum();
    assert_eq!(versioned, count(&prefix), "a second AWS-LC is linked");
}
