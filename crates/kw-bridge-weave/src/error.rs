// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::PathBuf;

/// Errors of the weave bridge.
#[derive(Debug, thiserror::Error)]
pub enum WeaveError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("canonical JSON error: {0}")]
    Canonical(String),
    #[error("kernel error: {0}")]
    Kernel(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("cryptography error: {0}")]
    Crypto(#[from] kw_crypto::CryptoError),
    #[error("interop binding sidecar: {0}")]
    Sidecar(String),
    #[error("invalid owner key material: {0}")]
    OwnerKey(String),
    #[error("device key declaration is missing at {0}; run `kw weave owner cosign` first")]
    MissingDeviceDeclaration(PathBuf),
    #[error("device key declaration already exists; pass --replace to co-sign a new declaration")]
    AlreadyCosigned,
    #[error(
        "the device declaration is not one of this device's weave-record key; co-sign the key it has now with `kw weave owner cosign --replace`"
    )]
    DeviceDeclarationMismatch,
    #[error("export refused: a local-only record may not leave the device")]
    LocalOnlyExported,
    #[error("export target already exists: {0}")]
    OutputExists(PathBuf),
    #[error("export is already running for this device")]
    ExportBusy,
    #[error(
        "export history exists but its chain state is missing; use --new-chain to start a new chain"
    )]
    MissingExportState,
    #[error("export exceeds the limits of the format: {0}")]
    Limit(String),
    #[error(
        "target {path} contains a manifest with digest {actual}, but this chain recorded pending digest {expected}; this path was not written by this export. Move that path aside and retry, or use --new-chain to abandon the old chain"
    )]
    PendingMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("export chain state is inconsistent with its history; refusing to continue")]
    StateMismatch,
    #[error("container write failed: {0}")]
    Container(String),
    #[error(
        "carried record {digest} no longer matches its stored original (sha256 {actual}); refusing the whole export"
    )]
    CarryDigestMismatch { digest: String, actual: String },
    #[error("refusing to carry received record: {0}")]
    CarryRefused(String),
    #[error("capability issuer declaration is not usable: {0}")]
    IssuerDeclaration(String),
    #[error("cosign-program accepts only a `program` key declaration: {0}")]
    NotProgramDeclaration(String),
}

impl From<kw_storage::StorageError> for WeaveError {
    fn from(error: kw_storage::StorageError) -> Self {
        Self::Storage(error.to_string())
    }
}

/// Prefix of every code in this crate. It is deliberately not `KW-`: the `KW-xxxx` registry
/// (`kw_contract::ErrorCode`, `docs/protocols/error-codes.md`) is frozen, and the bridge
/// registers its own codes in ADR 0006 ("Error codes") instead of taking numbers from it.
pub const CODE_PREFIX: &str = "KWW-";

impl WeaveError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::LocalOnlyExported => "KWW-1001",
            Self::MissingDeviceDeclaration(_) | Self::DeviceDeclarationMismatch => "KWW-1002",
            Self::OutputExists(_) => "KWW-1003",
            Self::CarryDigestMismatch { .. } => codes::EXPORT_CARRY_DIGEST_MISMATCH,
            Self::CarryRefused(_) => codes::EXPORT_CARRY_REFUSED,
            Self::IssuerDeclaration(_) => codes::EXPORT_ISSUER_DECLARATION,
            Self::NotProgramDeclaration(_) => codes::ISSUER_COSIGN_NOT_PROGRAM,
            _ => "KWW-1004",
        }
    }
}

/// Codes added by J2b (ADR 0007, "Error codes"): `KWW-1xxx` export, `KWW-2xxx` import, weave
/// keyset and pending trust, `KWW-3xxx` capability issuer and grant derivation. They live here,
/// next to the export codes, so the checks in this file cover every `KWW-` code; the intake crate
/// (`kw-weave-intake`) uses these constants. Codes are never renumbered or reused.
pub mod codes {
    /// `--carry-received`: a stored original no longer has the digest its index records.
    pub const EXPORT_CARRY_DIGEST_MISMATCH: &str = "KWW-1005";
    /// `--carry-received`: a record may not be carried (personal, missing, not a grant source).
    pub const EXPORT_CARRY_REFUSED: &str = "KWW-1006";
    /// The ingested capability issuer declaration is unusable at export time.
    pub const EXPORT_ISSUER_DECLARATION: &str = "KWW-1007";

    /// Import rejected: H1 verdict invalid.
    pub const IMPORT_INVALID: &str = "KWW-2001";
    /// Import rejected: unverifiable and not eligible for the pending-trust area.
    pub const IMPORT_UNVERIFIABLE: &str = "KWW-2002";
    /// Import rejected: H1 usage error (for example a keyset conflict).
    pub const IMPORT_USAGE: &str = "KWW-2003";
    /// Import rejected: the container's predecessor has not been accepted.
    pub const IMPORT_PREDECESSOR_MISSING: &str = "KWW-2004";
    /// Import refused before verification: the input is not a plain directory tree or file.
    pub const IMPORT_INPUT_REFUSED: &str = "KWW-2005";
    /// Import refused: the input exceeds the receiver's container size limit.
    pub const IMPORT_TOO_LARGE: &str = "KWW-2006";
    /// Accepted, but the container forks an existing chain of the same origin.
    pub const IMPORT_FORK: &str = "KWW-2007";
    /// Weave keyset: declaration refused (structure, class).
    pub const KEYSET_REFUSED: &str = "KWW-2008";
    /// Weave keyset: conflicting declaration for an existing key id.
    pub const KEYSET_CONFLICT: &str = "KWW-2009";
    /// Weave keyset: no declaration for that key id.
    pub const KEYSET_UNKNOWN_KEY: &str = "KWW-2010";
    /// Pending trust: no pending import with that id.
    pub const PENDING_UNKNOWN: &str = "KWW-2011";
    /// Pending trust: the container is still not valid under the current keyset.
    pub const PENDING_NOT_VALID: &str = "KWW-2012";
    /// `weave verify`: no stored import with that id.
    pub const VERIFY_UNKNOWN: &str = "KWW-2013";
    /// `weave verify`: re-verification does not reproduce the stored report.
    pub const VERIFY_NOT_REPRODUCED: &str = "KWW-2014";
    /// Intake storage, lock or I/O failure.
    pub const INTAKE_STORAGE: &str = "KWW-2015";
    /// Import refused: the verifier judged the container, but its manifest origin cannot be
    /// read back (K4 ④); nothing is stored with an empty origin.
    pub const IMPORT_FACTS_UNREADABLE: &str = "KWW-2016";
    /// Import refused: a signer is not covered by any declaration, or acts outside the class of
    /// the key it was rotated from (ADR 0013).
    pub const IMPORT_SIGNER_UNROOTED: &str = "KWW-2017";
    /// Import, promotion or derivation refused: `weave-record/1` is retired and the operator did
    /// not accept it for this call (ADR 0014).
    pub const WEAVE_V1_RETIRED: &str = "KWW-2018";

    /// Derive: no accepted `weave.grant` with that digest.
    pub const DERIVE_GRANT_UNKNOWN: &str = "KWW-3001";
    /// Derive: fresh H1 re-verification does not judge the grant valid.
    pub const DERIVE_NOT_VALID_NOW: &str = "KWW-3002";
    /// Derive: not a root grant signed by exactly one human key.
    pub const DERIVE_NOT_HUMAN_ROOT: &str = "KWW-3003";
    /// Derive: evidence kind or evidence reference check failed.
    pub const DERIVE_EVIDENCE: &str = "KWW-3004";
    /// Derive: a valid revocation of this grant exists.
    pub const DERIVE_REVOKED: &str = "KWW-3005";
    /// Derive: now is outside the grant window (or the window is unbounded).
    pub const DERIVE_WINDOW: &str = "KWW-3006";
    /// Derive: grantee is not this issuer key, or the issuer is not registered and ingested.
    pub const DERIVE_GRANTEE: &str = "KWW-3007";
    /// Derive: `kinds` or `actions` do not cover a Koinoweave capability proposal.
    pub const DERIVE_KINDS_ACTIONS: &str = "KWW-3008";
    /// Derive: scope strings do not parse to a valid KW-001 capability.
    pub const DERIVE_SCOPE: &str = "KWW-3009";
    /// Derive: the Axioweave action has no connected mapping (bridge `KW-6005`).
    pub const DERIVE_MAPPING: &str = "KWW-3010";
    /// Derive: this grant was already derived.
    pub const DERIVE_ALREADY_DERIVED: &str = "KWW-3011";
    /// Derive: another grant of the same origin carries the same `ticket_ref`.
    pub const DERIVE_TICKET_REUSED: &str = "KWW-3012";
    /// Derive: the same grant id is stored with more than one digest.
    pub const DERIVE_ID_BYTES_DIFFER: &str = "KWW-3013";
    /// Derive: the existing KW-001 admission path refused the derived capability.
    pub const DERIVE_ADMISSION: &str = "KWW-3014";
    /// Issuer: init or ingest failed (declaration, co-signature, registration).
    pub const ISSUER_REFUSED: &str = "KWW-3015";
    /// Issuer: private key file missing, malformed or unsafe.
    pub const ISSUER_KEY_FILE: &str = "KWW-3016";
    /// `cosign_program`: the declaration is not a `program` key declaration.
    pub const ISSUER_COSIGN_NOT_PROGRAM: &str = "KWW-3017";
    /// Derive (check 13, ADR 0008): an accepted import holds a `weave.erased` placeholder of the
    /// grant, of its evidence, of a revocation of it or of a human key declaration of the
    /// granter in an accepted original holding it; carrying refuses such a grant too (`KWW-1006`).
    pub const DERIVE_ERASURE_ATTESTED: &str = "KWW-3018";

    /// Derive (check 14, ADR 0011): the key that signed the grant is revoked in an accepted import,
    /// or a key revocation there cannot be verified or read.
    pub const DERIVE_KEY_REVOKED: &str = "KWW-3019";

    /// The export of the retired `weave-record/1` was asked for (ADR 0015).
    pub const WEAVE_V1_EXPORT: &str = "KWW-1008";
    /// The operator's `weave-policy/1` file is missing or the verifier refuses it (ADR 0015).
    pub const POLICY_REFUSED: &str = "KWW-2019";
    /// A weave identity directory or its recovery file is missing, unsafe or does not fit, or the
    /// verifier does not accept a change of it (ADR 0015).
    pub const WEAVE_IDENTITY: &str = "KWW-3020";
    /// The verifier does not accept that the grant authorises this issuer (ADR 0015).
    pub const DERIVE_NOT_AUTHORISED: &str = "KWW-3021";

    /// Every J2b code and every code added since (ADR 0008, ADR 0011, ADR 0015), for the registry checks.
    pub const ALL: &[&str] = &[
        EXPORT_CARRY_DIGEST_MISMATCH,
        EXPORT_CARRY_REFUSED,
        EXPORT_ISSUER_DECLARATION,
        IMPORT_INVALID,
        IMPORT_UNVERIFIABLE,
        IMPORT_USAGE,
        IMPORT_PREDECESSOR_MISSING,
        IMPORT_INPUT_REFUSED,
        IMPORT_TOO_LARGE,
        IMPORT_FORK,
        KEYSET_REFUSED,
        KEYSET_CONFLICT,
        KEYSET_UNKNOWN_KEY,
        PENDING_UNKNOWN,
        PENDING_NOT_VALID,
        VERIFY_UNKNOWN,
        VERIFY_NOT_REPRODUCED,
        INTAKE_STORAGE,
        IMPORT_FACTS_UNREADABLE,
        IMPORT_SIGNER_UNROOTED,
        WEAVE_V1_RETIRED,
        DERIVE_GRANT_UNKNOWN,
        DERIVE_NOT_VALID_NOW,
        DERIVE_NOT_HUMAN_ROOT,
        DERIVE_EVIDENCE,
        DERIVE_REVOKED,
        DERIVE_WINDOW,
        DERIVE_GRANTEE,
        DERIVE_KINDS_ACTIONS,
        DERIVE_SCOPE,
        DERIVE_MAPPING,
        DERIVE_ALREADY_DERIVED,
        DERIVE_TICKET_REUSED,
        DERIVE_ID_BYTES_DIFFER,
        DERIVE_ADMISSION,
        ISSUER_REFUSED,
        ISSUER_KEY_FILE,
        ISSUER_COSIGN_NOT_PROGRAM,
        DERIVE_ERASURE_ATTESTED,
        DERIVE_KEY_REVOKED,
        WEAVE_V1_EXPORT,
        POLICY_REFUSED,
        WEAVE_IDENTITY,
        DERIVE_NOT_AUTHORISED,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_errors() -> Vec<(WeaveError, &'static str)> {
        let io = || std::io::Error::other("x");
        vec![
            (WeaveError::LocalOnlyExported, "KWW-1001"),
            (
                WeaveError::MissingDeviceDeclaration(PathBuf::from("p")),
                "KWW-1002",
            ),
            (WeaveError::DeviceDeclarationMismatch, "KWW-1002"),
            (WeaveError::OutputExists(PathBuf::from("p")), "KWW-1003"),
            (WeaveError::Io(io()), "KWW-1004"),
            (WeaveError::AlreadyCosigned, "KWW-1004"),
            (WeaveError::ExportBusy, "KWW-1004"),
            (WeaveError::MissingExportState, "KWW-1004"),
            (WeaveError::StateMismatch, "KWW-1004"),
            (WeaveError::Sidecar("x".into()), "KWW-1004"),
            (kw_crypto::CryptoError::RandomFailure.into(), "KWW-1004"),
            (WeaveError::Limit("x".into()), "KWW-1004"),
            (WeaveError::Container("x".into()), "KWW-1004"),
            (
                WeaveError::CarryDigestMismatch {
                    digest: "d".into(),
                    actual: "a".into(),
                },
                "KWW-1005",
            ),
            (WeaveError::CarryRefused("x".into()), "KWW-1006"),
            (WeaveError::IssuerDeclaration("x".into()), "KWW-1007"),
            (WeaveError::NotProgramDeclaration("x".into()), "KWW-3017"),
        ]
    }

    /// J2b codes (ADR 0007) obey the same rules: `KWW-` prefix, never a frozen `KW-` registry
    /// string, never one of the four old colliding strings, and no code is used twice.
    #[test]
    fn j2b_codes_use_the_bridge_prefix_and_are_unique() {
        let old: Vec<String> = (1..=4).map(|n| format!("KW-{}{n:03}", 7)).collect();
        let mut seen = std::collections::BTreeSet::new();
        for code in codes::ALL {
            assert!(code.starts_with(CODE_PREFIX), "{code}");
            assert_eq!(code.len(), "KWW-0000".len(), "{code}");
            assert!(code[4..].chars().all(|c| c.is_ascii_digit()), "{code}");
            assert!(!code.starts_with("KW-"), "{code}");
            assert!(kw_contract::ErrorCode::from_code(code).is_none(), "{code}");
            assert!(!old.iter().any(|o| o == code), "{code}");
            assert!(seen.insert(*code), "{code} registered twice");
        }
        for (_, code) in sample_errors() {
            if code > "KWW-1004" {
                assert!(codes::ALL.contains(&code), "{code} missing from codes::ALL");
            }
        }
        assert!(codes::ALL.len() >= 36);
    }

    /// ADR 0008 adds one code after the last J2b one and registers it: `KWW-3018` (check 13,
    /// erasure attested in an accepted import); ADR 0011 adds `KWW-3019` (check 14, key revoked);
    /// ADR 0015 adds `KWW-3020` and `KWW-3021` (weave-record/2).
    /// Codes are never renumbered or reused.
    #[test]
    fn codes_of_later_adrs_are_registered_after_the_j2b_codes() {
        assert_eq!(codes::DERIVE_ERASURE_ATTESTED, "KWW-3018");
        assert_eq!(codes::DERIVE_KEY_REVOKED, "KWW-3019");
        assert_eq!(codes::WEAVE_IDENTITY, "KWW-3020");
        assert_eq!(codes::DERIVE_NOT_AUTHORISED, "KWW-3021");
        let mut in_3xxx: Vec<_> = codes::ALL
            .iter()
            .filter(|c| c.starts_with("KWW-3"))
            .collect();
        in_3xxx.sort();
        assert_eq!(
            in_3xxx[in_3xxx.len() - 4..],
            [
                &codes::DERIVE_ERASURE_ATTESTED,
                &codes::DERIVE_KEY_REVOKED,
                &codes::WEAVE_IDENTITY,
                &codes::DERIVE_NOT_AUTHORISED,
            ]
        );
        for code in [codes::DERIVE_ERASURE_ATTESTED, codes::DERIVE_KEY_REVOKED] {
            assert_eq!(codes::ALL.iter().filter(|c| **c == code).count(), 1);
        }
    }

    /// The bridge reports its own codes under `KWW-`, and none of them is a registered
    /// `KW-xxxx` string (the frozen registry is `kw_contract::ErrorCode`).
    #[test]
    fn codes_use_the_bridge_prefix_and_never_a_frozen_registry_string() {
        for (error, expected) in sample_errors() {
            let code = error.code();
            assert_eq!(code, expected, "code for {error}");
            assert!(code.starts_with(CODE_PREFIX), "{code}");
            assert!(
                !code.starts_with("KW-"),
                "{code} would sit in the frozen KW- namespace"
            );
            assert!(
                kw_contract::ErrorCode::from_code(code).is_none(),
                "{code} collides with the frozen registry"
            );
        }
    }

    /// The four colliding J1a strings are gone from the bridge sources (the needles are
    /// assembled here so this file does not match itself).
    #[test]
    fn old_colliding_codes_do_not_appear_in_the_bridge_sources() {
        let needles: Vec<String> = (1..=4).map(|n| format!("KW-{}{n:03}", 7)).collect();
        let mut stack = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR"))];
        let mut scanned = 0;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|name| name != "target") {
                        stack.push(path);
                    }
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    for needle in &needles {
                        assert!(
                            !text.contains(needle.as_str()),
                            "{} still mentions {needle}",
                            path.display()
                        );
                    }
                    scanned += 1;
                }
            }
        }
        assert!(scanned >= 5, "scanned only {scanned} source files");
    }
}
