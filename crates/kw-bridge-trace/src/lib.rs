// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Optional audit export for Traceweave-style consumers.
//!
//! # Status: optional adapter, not a Traceweave integration
//!
//! Traceweave's internal structures are experimental and are not a stable
//! external API (reviewed baseline, section 2). This crate therefore produces a
//! plain JSON *export envelope* over a [`kw_kernel::AuditSnapshot`]; it does not
//! write Traceweave databases, does not claim causal-graph conformance, and is
//! never required for field execution.
//!
//! Export is opt-in: the kernel holds the data, the operator decides to call this
//! adapter, and the recipient must validate every carried signature and digest
//! independently.

use kw_kernel::AuditSnapshot;

/// Export format identifier.
pub const EXPORT_FORMAT: &str = "kw-traceweave-export/2";

#[derive(Debug, thiserror::Error)]
pub enum TraceBridgeError {
    #[error("audit snapshot failed local chain verification; refusing to export")]
    ChainBroken,
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl TraceBridgeError {
    pub fn code(&self) -> &'static str {
        "KW-4005"
    }
}

/// Build the export value. Refuses to export a snapshot whose local event chain
/// did not verify.
pub fn build_audit_export(snapshot: &AuditSnapshot) -> Result<serde_json::Value, TraceBridgeError> {
    if !snapshot.chain_verified {
        return Err(TraceBridgeError::ChainBroken);
    }
    Ok(serde_json::json!({
        "format": EXPORT_FORMAT,
        "note": "Optional audit export with the complete local event log, receipts and capabilities. Not a Traceweave canonical record; the recipient must validate signatures and digests independently. Contains no secret keys, but does contain operational data.",
        "exported_at_unix": snapshot.exported_at_unix,
        "device": {
            "identity_id": snapshot.identity_id,
            "key_epoch": snapshot.key_epoch,
            "key_id": snapshot.key_id,
            "suite": snapshot.suite,
            "public_key": snapshot.public_key,
            "wr_key_id": snapshot.wr_key_id,
            "device_name": snapshot.device_name,
        },
        "chain_verified_locally": snapshot.chain_verified,
        "event_count": snapshot.events.len(),
        "events": snapshot.events,
        "receipts": snapshot.receipts,
        "capabilities": snapshot.capabilities,
    }))
}

/// Pretty JSON export used by the CLI.
pub fn export_json(snapshot: &AuditSnapshot) -> Result<String, TraceBridgeError> {
    Ok(serde_json::to_string_pretty(&build_audit_export(
        snapshot,
    )?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(chain_verified: bool) -> AuditSnapshot {
        AuditSnapshot {
            format: "kw-audit-export/2".to_owned(),
            identity_id: "identity-id".to_owned(),
            key_epoch: 1,
            key_id: "key-id".to_owned(),
            suite: "suite".to_owned(),
            public_key: "public-key".to_owned(),
            wr_key_id: "wr-key-id".to_owned(),
            device_name: "koinod".to_owned(),
            exported_at_unix: 1_800_000_000,
            chain_verified,
            events: Vec::new(),
            receipts: Vec::new(),
            capabilities: Vec::new(),
        }
    }

    #[test]
    fn export_envelope_is_explicitly_non_canonical() {
        let value = build_audit_export(&snapshot(true)).unwrap();
        assert_eq!(value["format"], EXPORT_FORMAT);
        assert_eq!(value["chain_verified_locally"], true);
        assert!(
            value["note"]
                .as_str()
                .unwrap()
                .contains("Not a Traceweave canonical record")
        );
        assert_eq!(value["format"], "kw-traceweave-export/2");
        assert_eq!(
            value["device"],
            serde_json::json!({
                "identity_id": "identity-id",
                "key_epoch": 1,
                "key_id": "key-id",
                "suite": "suite",
                "public_key": "public-key",
                "wr_key_id": "wr-key-id",
                "device_name": "koinod",
            })
        );
    }

    #[test]
    fn broken_chain_is_refused() {
        assert!(matches!(
            build_audit_export(&snapshot(false)),
            Err(TraceBridgeError::ChainBroken)
        ));
        let error = build_audit_export(&snapshot(false)).unwrap_err();
        assert_eq!(error.code(), "KW-4005");
    }
}
