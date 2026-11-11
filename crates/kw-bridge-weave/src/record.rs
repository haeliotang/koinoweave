// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Normal `weave-record/1` envelope construction and signatures.

use crate::error::WeaveError;
use crate::wr;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use serde_json::{Value, json};

/// Parts needed to build a normal record envelope.
#[derive(Clone, Debug)]
pub struct RecordSpec {
    pub kind: String,
    pub id: String,
    pub origin_instance: String,
    pub actor_type: String,
    pub actor_key: String,
    pub stage: String,
    pub recorded_at: String,
    pub occurred_at: Option<String>,
    pub body: Value,
    pub refs: Vec<Value>,
    pub labels: Option<Value>,
    pub salt: Option<String>,
}

impl RecordSpec {
    pub fn project(
        kind: impl Into<String>,
        id: impl Into<String>,
        instance: impl Into<String>,
        actor_key: impl Into<String>,
        stage: impl Into<String>,
        recorded_at: impl Into<String>,
        body: Value,
    ) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            origin_instance: instance.into(),
            actor_type: "device".to_owned(),
            actor_key: actor_key.into(),
            stage: stage.into(),
            recorded_at: recorded_at.into(),
            occurred_at: None,
            body,
            refs: Vec::new(),
            labels: None,
            salt: None,
        }
    }
}

/// Build the envelope value. Optional members are omitted when empty.
pub fn build(spec: &RecordSpec) -> Result<Value, WeaveError> {
    let mut value = json!({
        "format": "weave-record/1",
        "kind": spec.kind,
        "origin": {
            "project": crate::PROJECT,
            "instance": spec.origin_instance,
        },
        "id": spec.id,
        "stage": spec.stage,
        "actor": {
            "type": spec.actor_type,
            "key": spec.actor_key,
        },
        "recorded_at": spec.recorded_at,
        "body": spec.body,
    });
    let object = value.as_object_mut().expect("record envelope is an object");
    if let Some(occurred_at) = &spec.occurred_at {
        object.insert("occurred_at".to_owned(), Value::String(occurred_at.clone()));
    }
    if !spec.refs.is_empty() {
        object.insert("refs".to_owned(), Value::Array(spec.refs.clone()));
    }
    if let Some(labels) = &spec.labels {
        object.insert("labels".to_owned(), labels.clone());
    }
    if let Some(salt) = &spec.salt {
        object.insert("salt".to_owned(), Value::String(salt.clone()));
    }
    Ok(value)
}

/// Append an already-computed Ed25519 signature to a record's `sigs` array.
pub fn append_signature(
    record: &mut Value,
    key_id: &str,
    signature: &[u8; 64],
) -> Result<(), WeaveError> {
    let entry = json!({
        "alg": "ed25519",
        "key": key_id,
        "value": wr::b64_encode(signature),
    });
    let object = record
        .as_object_mut()
        .expect("record envelope is an object");
    let mut entries = object
        .remove("sigs")
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    entries.push(entry);
    entries.sort_by(|a, b| {
        a.get("key")
            .and_then(Value::as_str)
            .cmp(&b.get("key").and_then(Value::as_str))
    });
    object.insert("sigs".to_owned(), Value::Array(entries));
    Ok(())
}

/// Sign a record with an Ed25519 key and append the `sigs` entry.
pub fn sign(record: &mut Value, key_id: &str, key: &SigningKey) -> Result<(), WeaveError> {
    let digest = wr::record_digest(record)?;
    let signature = key.sign(&wr::record_sig_message(&digest));
    append_signature(record, key_id, &signature.to_bytes())
}

/// Verify one signature entry against a public key.
pub fn verify_signature(
    record: &Value,
    key_id: &str,
    verifying_key: &VerifyingKey,
) -> Result<bool, WeaveError> {
    let digest = wr::record_digest(record)?;
    let message = wr::record_sig_message(&digest);
    let Some(entries) = record.get("sigs").and_then(Value::as_array) else {
        return Ok(false);
    };
    for entry in entries {
        if entry.get("key").and_then(Value::as_str) != Some(key_id) {
            continue;
        }
        let Some(value) = entry.get("value").and_then(Value::as_str) else {
            continue;
        };
        let bytes =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, value)
                .map_err(|error| WeaveError::Canonical(format!("signature base64: {error}")))?;
        let signature = ed25519_dalek::Signature::from_slice(&bytes)
            .map_err(|error| WeaveError::Canonical(format!("signature: {error}")))?;
        return Ok(verifying_key.verify_strict(&message, &signature).is_ok());
    }
    Ok(false)
}

/// Canonical record file bytes (canonical JSON plus one LF).
pub fn file_bytes(record: &Value) -> Result<Vec<u8>, WeaveError> {
    let mut bytes = wr::canonical(record)?.into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}
