// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::PathBuf;

/// Errors from the `weave-record/1` export adapter.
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
    #[error("invalid owner key material: {0}")]
    OwnerKey(String),
    #[error("device key declaration is missing at {0}; run `kw weave owner cosign` first")]
    MissingDeviceDeclaration(PathBuf),
    #[error("device key declaration already exists; pass --replace to co-sign a new declaration")]
    AlreadyCosigned,
    #[error("device declaration does not match the opened device key")]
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
    #[error("export exceeds weave-record/1 limits: {0}")]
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
            _ => "KWW-1004",
        }
    }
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
            (WeaveError::Limit("x".into()), "KWW-1004"),
            (WeaveError::Container("x".into()), "KWW-1004"),
        ]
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
