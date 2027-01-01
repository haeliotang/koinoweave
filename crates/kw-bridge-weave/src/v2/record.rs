// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Digests (section 2.2), envelopes (section 4), signing (section 3.2) and identity events
//! (section 5.2).

use crate::error::WeaveError;
use crate::v2::FORMAT;
use crate::wr;
use kw_crypto::weave2::{Weave2Purpose, Weave2SecretKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha384};

pub const KIND_IDENTITY: &str = "weave.identity";

fn digest(purpose: &str, bytes: &[u8]) -> String {
    let digest = Sha384::new()
        .chain_update(FORMAT)
        .chain_update(b"/")
        .chain_update(purpose)
        .chain_update(b"\n")
        .chain_update(bytes)
        .finalize();
    format!("sha384:{}", hex::encode(digest))
}

/// Identifies the content of a record: everything but `sigs`.
pub fn record_digest(record: &Value) -> Result<String, WeaveError> {
    let mut content = record.clone();
    if let Some(object) = content.as_object_mut() {
        object.remove("sigs");
    }
    Ok(digest("record", wr::canonical(&content)?.as_bytes()))
}

/// Of the canonical bytes, without a final LF.
pub fn manifest_digest(canonical: &[u8]) -> String {
    digest("manifest", canonical)
}

/// Of complete file bytes. It covers the signatures and identifies nothing.
pub fn file_digest(bytes: &[u8]) -> String {
    digest("file", bytes)
}

/// A key that signs, with the identity and the event it is listed in. `event` is `None` for an
/// event of the signer's own log.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    pub key: &'a Weave2SecretKey,
    pub identity: &'a str,
    pub event: Option<&'a str>,
}

/// The sorted `signers` of a record or manifest.
pub fn signers(signers: &[Signer<'_>]) -> Value {
    let mut entries: Vec<(String, Value)> = signers
        .iter()
        .map(|signer| {
            let key = signer.key.key_id();
            let entry = json!({"event": signer.event, "identity": signer.identity, "key": key});
            (key, entry)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.into_iter().map(|(_, entry)| entry).collect()
}

/// The signatures over `digest`, in the order of `signers`.
pub fn signatures<'a>(
    signers: &[Signer<'a>],
    digest: &str,
    purpose: impl Fn(Option<&'a str>) -> Weave2Purpose<'a>,
) -> Result<Value, WeaveError> {
    let mut entries = Vec::new();
    for signer in signers {
        let value = signer
            .key
            .sign(purpose(signer.event), signer.identity, digest)?;
        let key = signer.key.key_id();
        entries.push((
            key.clone(),
            json!({"key": key, "value": wr::b64_encode(&value)}),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries.into_iter().map(|(_, entry)| entry).collect())
}

/// Members of a record that depend on what it says.
pub struct Record<'a> {
    pub kind: &'a str,
    /// The identity that publishes it.
    pub instance: &'a str,
    pub id: &'a str,
    pub stage: &'a str,
    pub actor: Value,
    pub recorded_at: &'a str,
    pub body: Value,
}

/// An envelope without `signers` and `sigs`.
pub fn envelope(record: Record<'_>) -> Value {
    json!({
        "format": FORMAT,
        "kind": record.kind,
        "origin": {"project": crate::PROJECT, "instance": record.instance},
        "id": record.id,
        "stage": record.stage,
        "actor": record.actor,
        "recorded_at": record.recorded_at,
        "body": record.body,
    })
}

/// Build and sign a record. Signers are part of the signed content.
pub fn signed(record: Record<'_>, by: &[Signer<'_>]) -> Result<Value, WeaveError> {
    let mut value = envelope(record);
    value["signers"] = signers(by);
    let digest = record_digest(&value)?;
    value["sigs"] = signatures(by, &digest, |event| match event {
        Some(event) => Weave2Purpose::Record { event },
        None => Weave2Purpose::IdentityEvent,
    })?;
    Ok(value)
}

/// What a key of an identity may sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    Control,
    Record,
    Manifest,
}

impl KeyPurpose {
    pub const ALL: [Self; 3] = [Self::Control, Self::Record, Self::Manifest];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Record => "record",
            Self::Manifest => "manifest",
        }
    }
}

/// An identity event (section 5.2). The rules between its members are the caller's.
pub struct Event<'a> {
    pub identity: &'a str,
    /// Names this record; random, because two events of one place in the log can exist.
    pub id: &'a str,
    pub recorded_at: &'a str,
    /// `inception`, `rotation`, `recovery` or `deactivation`.
    pub kind: &'a str,
    pub class: &'a str,
    pub seq: u64,
    pub epoch: u64,
    pub prev: Option<&'a str>,
    pub keys: &'a [(KeyPurpose, &'a Weave2SecretKey)],
    /// Key id of the recovery key that is committed to.
    pub recovery: &'a str,
    /// The recovery key that signs this event.
    pub recovery_key: Option<&'a Weave2SecretKey>,
    pub reason: Option<&'a str>,
    /// Key id, `at`, `retired` or `compromised`.
    pub cutoffs: &'a [(String, String, &'static str)],
    pub history_cutoff: Option<&'a str>,
}

impl Event<'_> {
    /// The signed record. `authority` is the control key before this event, for a rotation.
    pub fn sign(&self, authority: Option<&Weave2SecretKey>) -> Result<Value, WeaveError> {
        let public = |key: &Weave2SecretKey| wr::b64_encode(key.public_bytes());
        let mut keys: Vec<(String, Value)> = self
            .keys
            .iter()
            .map(|(purpose, key)| {
                let id = key.key_id();
                let entry = json!({
                    "key": id,
                    "public_key": public(key),
                    "purpose": purpose.as_str(),
                    "valid_until": null,
                });
                (id, entry)
            })
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        let mut cutoffs = self.cutoffs.to_vec();
        cutoffs.sort();
        let body = json!({
            "type": self.kind,
            "class": self.class,
            "seq": self.seq,
            "epoch": self.epoch,
            "prev": self.prev,
            "keys": keys.into_iter().map(|(_, entry)| entry).collect::<Value>(),
            "recovery": self.recovery,
            "recovery_key": self.recovery_key.map(|key| json!({
                "key": key.key_id(),
                "public_key": public(key),
            })),
            "reason": self.reason,
            "cutoffs": cutoffs
                .iter()
                .map(|(key, at, reason)| json!({"at": at, "key": key, "reason": reason}))
                .collect::<Value>(),
            "history_cutoff": self.history_cutoff,
        });
        let by: Vec<Signer<'_>> = self
            .keys
            .iter()
            .map(|(_, key)| *key)
            .chain(authority)
            .chain(self.recovery_key)
            .map(|key| Signer {
                key,
                identity: self.identity,
                event: None,
            })
            .collect();
        signed(
            Record {
                kind: KIND_IDENTITY,
                instance: self.identity,
                id: self.id,
                stage: "accepted",
                actor: json!({"type": self.class, "identity": self.identity}),
                recorded_at: self.recorded_at,
                body,
            },
            &by,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix A of the specification.
    #[test]
    fn digests_of_the_specification() {
        assert_eq!(
            record_digest(&json!({})).unwrap(),
            "sha384:1b458936b0e4dcb0024d850702c2f01ed12e928d4201b20ba104e17f1c0b9962507b68c1265645f945a6094643b27753"
        );
        assert_eq!(
            manifest_digest(b"{}"),
            "sha384:828126612d1a0ad9eb6865488b18ef43dc70387135e751098eed68c4740005ecf3aa799ed7ff75b50760a2467d1a7a48"
        );
        assert_eq!(
            file_digest(b"{}"),
            "sha384:92890601b18448cf21c7aface9aaa0efdc9517bc1f88cec00f2d60c83a60980e06247e497c324c3d2cec6918332ff1a1"
        );
    }
}
