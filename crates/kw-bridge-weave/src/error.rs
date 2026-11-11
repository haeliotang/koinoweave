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

impl WeaveError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::LocalOnlyExported => "KW-7001",
            Self::MissingDeviceDeclaration(_) | Self::DeviceDeclarationMismatch => "KW-7002",
            Self::OutputExists(_) => "KW-7003",
            _ => "KW-7004",
        }
    }
}
