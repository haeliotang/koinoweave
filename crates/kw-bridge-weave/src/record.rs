// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Normal `weave-record/1` envelope construction and signatures.

use crate::error::WeaveError;
use crate::wr;
use kw_crypto::weave::{ALGORITHM, WrPublicKey, WrSecretKey, parse_digest};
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
        "alg": ALGORITHM,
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

/// Sign a record with a WR key and append the `sigs` entry.
pub fn sign(record: &mut Value, key: &WrSecretKey) -> Result<(), WeaveError> {
    let signature = key.sign_record(&raw_digest(record)?)?;
    append_signature(record, key.public_key().key_id().as_str(), &signature)
}

fn raw_digest(record: &Value) -> Result<[u8; 32], WeaveError> {
    parse_digest(&wr::record_digest(record)?)
        .ok_or_else(|| WeaveError::Canonical("record digest".to_owned()))
}

/// Does the record carry a valid signature of this key? The entry must name the algorithm
/// `ed25519`; whatever is malformed is not a signature.
pub fn verify_signature(record: &Value, key: &WrPublicKey) -> Result<bool, WeaveError> {
    let digest = raw_digest(record)?;
    let key_id = key.key_id();
    let text = |entry: &Value, member: &str| -> Option<String> {
        entry.get(member).and_then(Value::as_str).map(str::to_owned)
    };
    let entry = record
        .get("sigs")
        .and_then(Value::as_array)
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| text(entry, "key").as_deref() == Some(key_id.as_str()))
        });
    let Some(entry) = entry else {
        return Ok(false);
    };
    let (Some(alg), Some(signature)) = (
        text(entry, "alg"),
        text(entry, "value").and_then(|value| wr::b64_decode(&value)),
    ) else {
        return Ok(false);
    };
    Ok(key.verify_record(&alg, &digest, &signature).is_ok())
}

/// The key that a `weave.key.declared` record declares, if its key id belongs to it.
pub fn declared_key(declaration: &Value) -> Option<WrPublicKey> {
    let text = |pointer: &str| declaration.pointer(pointer).and_then(Value::as_str);
    if text("/body/algorithm") != Some(ALGORITHM) {
        return None;
    }
    let key = WrPublicKey::from_bytes(&wr::b64_decode(text("/body/public_key")?)?).ok()?;
    (text("/body/key") == Some(key.key_id().as_str())).then_some(key)
}

/// Canonical record file bytes (canonical JSON plus one LF).
pub fn file_bytes(record: &Value) -> Result<Vec<u8>, WeaveError> {
    let mut bytes = wr::canonical(record)?.into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}
