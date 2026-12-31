// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The `kw-receipt-bundle/2` carrier.
//!
//! A bundle is a plain JSON carrier for already-signed artifacts. It is **not**
//! itself signed and its metadata is untrusted: receivers verify each identity record,
//! capability envelope and receipt independently.

use crate::error::KernelError;
use kw_contract::{
    ErrorCode, IdentityId, MAX_CARRIER_BYTES, MAX_CARRIER_ITEMS, is_uuid_v4, strict,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Bundle format identifier.
pub const BUNDLE_FORMAT: &str = "kw-receipt-bundle/2";
/// 9999-12-31T23:59:59Z
const MAX_UNIX: i64 = 253_402_300_799;

/// A portable set of identity records, capabilities and receipts for offline transfer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBundle {
    pub format: String,
    pub bundle_id: String,
    pub created_at_unix: i64,
    /// Claimed exporter, information only.
    pub origin_identity_id: IdentityId,
    /// Complete KW-004 records of the identities that the other artifacts name.
    pub identity_records: Vec<Value>,
    /// Complete signed KW-001 envelopes referenced by `receipts`.
    pub capabilities: Vec<Value>,
    /// Complete signed KW-002 receipts.
    pub receipts: Vec<Value>,
}

impl ReceiptBundle {
    /// Size and strict JSON: `KW-1001`. Everything else about the carrier: `KW-5007`. The items
    /// are not validated yet.
    pub fn parse(bytes: &[u8]) -> Result<Self, KernelError> {
        let document = strict::parse_object(bytes, MAX_CARRIER_BYTES)?;
        let malformed = |detail: &str| KernelError::new(ErrorCode::BundleMalformed, detail);
        let bundle: Self = serde_json::from_value(document)
            .map_err(|e| malformed(&crate::events::bounded(&e.to_string())))?;
        if bundle.format != BUNDLE_FORMAT {
            return Err(malformed("unsupported bundle format"));
        }
        if !is_uuid_v4(&bundle.bundle_id) {
            return Err(malformed("bundle_id must be a lowercase v4 UUID"));
        }
        if !(0..=MAX_UNIX).contains(&bundle.created_at_unix) {
            return Err(malformed("created_at_unix is out of range"));
        }
        for items in [
            &bundle.identity_records,
            &bundle.capabilities,
            &bundle.receipts,
        ] {
            if items.len() > MAX_CARRIER_ITEMS || !items.iter().all(Value::is_object) {
                return Err(malformed("each array holds at most 4096 objects"));
            }
        }
        Ok(bundle)
    }
}
