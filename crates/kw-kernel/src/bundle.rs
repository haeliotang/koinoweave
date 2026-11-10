// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Offline receipt bundles.
//!
//! A bundle is a plain JSON carrier for already-signed artifacts. It is **not**
//! itself signed and its metadata is untrusted: receivers verify each capability
//! envelope and each receipt independently. Bundles include only capabilities
//! referenced by the exported receipts, to keep disclosure minimal by default.

use crate::error::KernelError;
use kw_contract::is_uuid_v4;
use serde::{Deserialize, Serialize};

/// Bundle format identifier.
pub const BUNDLE_FORMAT: &str = "kw-receipt-bundle/1";

/// Maximum number of artifacts accepted in one bundle (policy bound, not a
/// protocol promise).
pub const MAX_BUNDLE_ARTIFACTS: usize = 4096;

/// A portable set of signed capabilities and receipts for offline transfer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptBundle {
    pub format: String,
    pub bundle_id: String,
    pub created_at_unix: i64,
    pub origin_device_id: String,
    pub origin_device_key_id: String,
    pub origin_public_key_hex: String,
    /// Complete signed KW-001 envelopes referenced by `receipts`.
    pub capabilities: Vec<serde_json::Value>,
    /// Complete signed KW-002 receipts.
    pub receipts: Vec<serde_json::Value>,
}

impl ReceiptBundle {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.format != BUNDLE_FORMAT {
            return Err(KernelError::new(
                kw_contract::ErrorCode::BundleMalformed,
                format!("unsupported bundle format `{}`", self.format),
            ));
        }
        if !is_uuid_v4(&self.bundle_id) {
            return Err(KernelError::new(
                kw_contract::ErrorCode::BundleMalformed,
                "bundle_id must be a lowercase v4 UUID",
            ));
        }
        if self.capabilities.len() > MAX_BUNDLE_ARTIFACTS
            || self.receipts.len() > MAX_BUNDLE_ARTIFACTS
        {
            return Err(KernelError::new(
                kw_contract::ErrorCode::BundleMalformed,
                "bundle contains too many artifacts",
            ));
        }
        if hex::decode(&self.origin_public_key_hex)
            .map(|bytes| bytes.len() != 32)
            .unwrap_or(true)
        {
            return Err(KernelError::new(
                kw_contract::ErrorCode::BundleMalformed,
                "origin_public_key_hex must be 32 bytes of hex",
            ));
        }
        Ok(())
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, KernelError> {
        let bundle: Self = serde_json::from_slice(bytes)?;
        bundle.validate()?;
        Ok(bundle)
    }
}
