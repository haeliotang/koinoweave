// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The other side of `weave-record/2`: a person who grants, a program that publishes, and their
//! containers. Every key is made for one test run and thrown away.

#![allow(dead_code)]

use crate::support::{MemoryRecovery, SUITE, copy_dir, device};
use kw_bridge_weave::v2::record::{self, Event, KeyPurpose, Record, Signer};
use kw_bridge_weave::wr;
use kw_crypto::weave2::{self, Weave2Purpose, Weave2SecretKey, Weave2Suite};
use kw_kernel::Device;
use kw_weave_intake::issuer::{self, IssuerDir, Registration};
use kw_weave_intake::v2::derive::{self, By};
use kw_weave_intake::v2::identity::{self, IdentityDir, Use};
use kw_weave_intake::v2::import::{self, Outcome};
use kw_weave_intake::v2::recovery::RecoveryPath;
use kw_weave_intake::v2::{Policy, judge};
use kw_weave_intake::{Result, derive::Derived};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tempfile::TempDir;

pub const NOW_MS: i64 = crate::common::NOW * 1000;
pub const DAY_MS: i64 = 86_400_000;
pub const RECORDED: &str = "2026-11-20T09:00:00.000Z";
pub const UNTIL: &str = "2026-12-20T00:00:00.000Z";
pub const TICKET: &str = "AXW-HANDOFF-2001";
pub const PASSPHRASE: &str = "a passphrase for tests only";

pub fn ts(millis: i64) -> String {
    judge::ts(millis).unwrap()
}

/// An identity of somebody else, with its whole log.
pub struct Party {
    pub id: String,
    pub class: &'static str,
    purpose: KeyPurpose,
    control: Weave2SecretKey,
    key: Weave2SecretKey,
    recovery: String,
    epoch: u64,
    pub log: Vec<Value>,
    /// The identity whose program publishes what this one signs.
    pub publisher: Option<String>,
}

/// The key id of a recovery key that nobody has: making one takes a second.
fn no_recovery_key() -> String {
    format!("slhdsa-sha2-192s:{}", "ab".repeat(48))
}

fn composite() -> Weave2SecretKey {
    Weave2SecretKey::generate(Weave2Suite::Composite).unwrap()
}

impl Party {
    pub fn new(class: &'static str, purpose: KeyPurpose) -> Self {
        Self::with_recovery(class, purpose, &no_recovery_key())
    }

    pub fn with_recovery(class: &'static str, purpose: KeyPurpose, recovery: &str) -> Self {
        let mut party = Self {
            id: weave2::new_identity_id().unwrap(),
            class,
            purpose,
            control: composite(),
            key: composite(),
            recovery: recovery.to_owned(),
            epoch: 0,
            log: Vec::new(),
            publisher: None,
        };
        party.append("inception", None, None, None, &[]);
        party
    }

    fn append(
        &mut self,
        kind: &str,
        authority: Option<&Weave2SecretKey>,
        recovery_key: Option<&Weave2SecretKey>,
        reason: Option<&str>,
        cutoffs: &[(String, String, &'static str)],
    ) {
        let prev = self.log.last().map(digest);
        let event = Event {
            identity: &self.id,
            id: &format!("event-{}", self.log.len()),
            recorded_at: "2026-11-01T00:00:00.000Z",
            kind,
            class: self.class,
            seq: self.log.len() as u64,
            epoch: self.epoch,
            prev: prev.as_deref(),
            keys: &[
                (KeyPurpose::Control, &self.control),
                (self.purpose, &self.key),
            ],
            recovery: &self.recovery,
            recovery_key,
            reason,
            cutoffs,
            history_cutoff: None,
        };
        let event = event.sign(authority).unwrap();
        self.log.push(event);
    }

    /// Replace the keys by a rotation.
    pub fn rotate(&mut self) {
        let control = std::mem::replace(&mut self.control, composite());
        self.key = composite();
        self.append("rotation", Some(&control), None, None, &[]);
    }

    /// As [`Self::rotate`], and the old key is compromised since `since`.
    pub fn rotate_out(&mut self, since: &str) {
        let old = self.key.key_id();
        let control = std::mem::replace(&mut self.control, composite());
        self.key = composite();
        let cutoffs = [(old, since.to_owned(), "compromised")];
        self.append("rotation", Some(&control), None, None, &cutoffs);
    }

    /// Two rotations of one state, as after a theft of the control key.
    pub fn fork(&mut self) {
        let control = std::mem::replace(&mut self.control, composite());
        self.key = composite();
        self.append("rotation", Some(&control), None, None, &[]);
        let one = self.log.pop().unwrap();
        self.key = composite();
        self.control = composite();
        self.append("rotation", Some(&control), None, None, &[]);
        self.log.push(one);
    }

    /// Take the keys back with `recovery`; the old key counts only until `since`.
    pub fn recover(&mut self, recovery: &Weave2SecretKey, since: &str) {
        let old = self.key.key_id();
        self.control = composite();
        self.key = composite();
        self.epoch += 1;
        self.recovery = no_recovery_key();
        let cutoffs = [(old, since.to_owned(), "compromised")];
        let reason = Some("key-compromise");
        self.append("recovery", None, Some(recovery), reason, &cutoffs);
    }

    pub fn inception(&self) -> String {
        digest(&self.log[0])
    }
    pub fn head(&self) -> String {
        digest(self.log.last().unwrap())
    }
    pub fn anchor(&self) -> Value {
        json!({"head": null, "identity": self.id, "inception": self.inception()})
    }

    /// A record of this identity, signed by it and by `others`. `labels` is `public`.
    pub fn record(&self, kind: &str, id: &str, body: Value, others: &[&Party]) -> Value {
        self.record_at(kind, id, body, others, RECORDED)
    }

    pub fn record_at(
        &self,
        kind: &str,
        id: &str,
        body: Value,
        others: &[&Party],
        recorded_at: &str,
    ) -> Value {
        let mut value = record::envelope(Record {
            kind,
            instance: self.publisher.as_deref().unwrap_or(&self.id),
            id,
            stage: "accepted",
            actor: json!({"identity": self.id, "type": self.class}),
            recorded_at,
            body,
        });
        value["origin"]["project"] = "axioweave".into();
        value["labels"] = json!({"sensitivity": "public"});
        let parties: Vec<&Party> = std::iter::once(self)
            .chain(others.iter().copied())
            .collect();
        sign(&mut value, &parties);
        value
    }
}

/// Sign `value` with the record keys of `parties`.
pub fn sign(value: &mut Value, parties: &[&Party]) {
    let heads: Vec<String> = parties.iter().map(|party| party.head()).collect();
    let signers: Vec<Signer<'_>> = parties
        .iter()
        .zip(&heads)
        .map(|(party, head)| Signer {
            key: &party.key,
            identity: &party.id,
            event: Some(head),
        })
        .collect();
    value["signers"] = record::signers(&signers);
    let digest = digest(value);
    value["sigs"] = record::signatures(&signers, &digest, |event| Weave2Purpose::Record {
        event: event.unwrap(),
    })
    .unwrap();
}

pub fn digest(value: &Value) -> String {
    record::record_digest(value).unwrap()
}

/// A reference in the form of the format.
pub fn reference(value: &Value) -> Value {
    json!({
        "digest": digest(value),
        "id": value["id"],
        "kind": value["kind"],
        "origin": value["origin"],
    })
}

/// A container as a program of the publisher would write it.
pub struct Container<'a> {
    pub publisher: &'a Party,
    pub records: Vec<Value>,
    /// The manifest before this one.
    pub previous: Option<Value>,
    pub created_at: &'a str,
}

impl Container<'_> {
    /// Write the directory `out`; returns the manifest.
    pub fn write(&self, out: &Path) -> Value {
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut entries = BTreeMap::new();
        for value in &self.records {
            let bytes = wr::canonical(value).unwrap().into_bytes();
            let digest = digest(value);
            let hex = digest.strip_prefix("sha384:").unwrap();
            let entry = json!({
                "digest": digest,
                "file_digest": record::file_digest(&bytes),
                "id": value["id"],
                "kind": value["kind"],
            });
            entries.insert(digest.clone(), entry);
            files.insert(format!("records/{hex}.json"), bytes);
        }
        let canonical = |value: &Value| wr::canonical(value).unwrap().into_bytes();
        let previous = self.previous.as_ref().map(|previous| {
            let bytes = canonical(previous);
            let digest = record::manifest_digest(&bytes);
            files.insert("previous/manifest.json".to_owned(), bytes);
            json!({"digest": digest, "format": "weave-record/2"})
        });
        let event = self.publisher.head();
        let signer = [Signer {
            key: &self.publisher.key,
            identity: &self.publisher.id,
            event: Some(&event),
        }];
        let manifest = json!({
            "blobs": [],
            "created_at": self.created_at,
            "format": "weave-record/2",
            "origin": {"instance": self.publisher.id, "project": "axioweave"},
            "previous_manifest": previous,
            "records": entries.into_values().collect::<Vec<_>>(),
            "signers": record::signers(&signer),
        });
        let bytes = canonical(&manifest);
        let digest = record::manifest_digest(&bytes);
        files.insert("manifest.json".to_owned(), bytes);
        let signatures = record::signatures(&signer, &digest, |event| Weave2Purpose::Manifest {
            event: event.unwrap(),
        });
        let attestation = json!({
            "digest": digest,
            "format": "weave-record/2",
            "signatures": signatures.unwrap(),
            "timestamps": [],
        });
        files.insert(
            "signatures/manifest.sig.json".to_owned(),
            canonical(&attestation),
        );
        for (name, bytes) in files {
            let path = out.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        manifest
    }
}

/// What a grant says, as the other side wants it.
pub struct Grant {
    pub id: &'static str,
    pub ticket: &'static str,
    pub kinds: Value,
    pub actions: Value,
    pub valid_until: Value,
    pub recorded_at: &'static str,
}

impl Default for Grant {
    fn default() -> Self {
        Self {
            id: "grant-1",
            ticket: TICKET,
            kinds: json!(["koinoweave.capability"]),
            actions: json!(["propose"]),
            valid_until: json!(UNTIL),
            recorded_at: RECORDED,
        }
    }
}

/// Everything around one device, in a directory of its own.
pub struct World {
    pub tmp: TempDir,
    pub device: Device,
    pub human: Party,
    pub publisher: Party,
    /// The identity that grants name as grantee.
    pub grantee: (String, String),
    pub policy: Value,
}

struct Ready {
    dir: TempDir,
}

/// `dev` with the registered issuer `issuer`, and the identity `identity` with `identity.recovery`.
static READY: LazyLock<Ready> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut device = device(&root.join("dev"));
    let registration = Registration {
        label: "capability issuer",
        accept_classical_provenance: false,
        weave_2: true,
        valid_until: None,
        declaration_out: None,
    };
    let recovery = MemoryRecovery::default();
    let issuer = root.join("issuer");
    let now = crate::common::NOW;
    issuer::init(
        &mut device,
        &issuer,
        SUITE,
        None,
        &recovery,
        &registration,
        now,
    )
    .unwrap();
    let path = recovery_path(root, "identity");
    identity::init(
        &root.join("identity"),
        Use::Issuer,
        &path,
        &root.join("dev"),
        NOW_MS,
    )
    .unwrap();
    Ready { dir }
});

pub fn recovery_path(root: &Path, name: &str) -> RecoveryPath {
    RecoveryPath::new(
        root.join(format!("{name}.recovery")),
        PASSPHRASE.to_owned().into(),
    )
}

pub fn policy_of(anchors: &[Value]) -> Value {
    let approved = json!({"cutoff": null, "state": "approved"});
    let mut anchors = anchors.to_vec();
    anchors.sort_by_key(|anchor| anchor["identity"].as_str().unwrap().to_owned());
    json!({
        "anchors": anchors,
        "digest_cutoff": null,
        "evaluation_time": ts(NOW_MS),
        "format": "weave-policy/1",
        "suites": {"mldsa65-ed25519-sha512": approved, "slhdsa-sha2-192s": approved},
        "tsa": [],
        "version": 1,
    })
}

pub fn policy(value: &Value) -> Policy {
    Policy::parse(wr::canonical(value).unwrap().as_bytes()).unwrap()
}

impl World {
    pub fn new() -> Self {
        Self::with_human(Party::new("human", KeyPurpose::Record))
    }

    pub fn with_human(mut human: Party) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(READY.dir.path(), tmp.path());
        let device = crate::support::open(&tmp.path().join("dev"));
        let publisher = Party::new("program", KeyPurpose::Manifest);
        human.publisher = Some(publisher.id.clone());
        let grantee = {
            let dir = IdentityDir::open(&tmp.path().join("identity")).unwrap();
            let log = dir.log();
            (log.identity().to_owned(), log.inception().to_owned())
        };
        let policy = policy_of(&[human.anchor(), publisher.anchor()]);
        Self {
            tmp,
            device,
            human,
            publisher,
            grantee,
            policy,
        }
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    /// The record of the decision that a grant rests on. Nobody signs it but the container.
    pub fn evidence(&self, id: &str) -> Value {
        let mut value = record::envelope(Record {
            kind: "axioweave.ticket-handoff",
            instance: &self.publisher.id,
            id,
            stage: "proposed",
            actor: json!({"identity": self.publisher.id, "type": self.publisher.class}),
            recorded_at: RECORDED,
            body: json!({"note": "test only"}),
        });
        value["origin"]["project"] = "axioweave".into();
        value["labels"] = json!({"sensitivity": "personal"});
        value["salt"] = wr::b64_encode(&[7; 32]).into();
        value["signers"] = json!([]);
        value["sigs"] = json!([]);
        value
    }

    pub fn grant_body(&self, grant: &Grant, evidence: &Value) -> Value {
        json!({"action": "grant", "grant": {
            "actions": grant.actions,
            "depth": 0,
            "evidence": reference(evidence),
            "grantee": {"identity": self.grantee.0, "inception": self.grantee.1},
            "kinds": grant.kinds,
            "remedy": null,
            "scope": [
                format!("koinoweave.ticket_ref={}", grant.ticket),
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=3",
            ],
            "valid_until": grant.valid_until,
        }})
    }

    pub fn grant(&self, grant: &Grant, evidence: &Value) -> Value {
        let body = self.grant_body(grant, evidence);
        self.human
            .record_at("weave.grant", grant.id, body, &[], grant.recorded_at)
    }

    pub fn revocation(&self, grant: &Value, at: &str) -> Value {
        let body = json!({"action": "revoke", "revoke": {
            "at": at, "cause": "ended", "grant": reference(grant), "reason": null,
        }});
        self.human.record("weave.grant", "revocation-1", body, &[])
    }

    /// A container of the publisher with the logs of both and `records`.
    pub fn container(&self, records: &[&Value], previous: Option<&Value>) -> Container<'_> {
        let logs = self.publisher.log.iter().chain(&self.human.log);
        Container {
            publisher: &self.publisher,
            records: logs.chain(records.iter().copied()).cloned().collect(),
            previous: previous.cloned(),
            created_at: "2026-11-23T12:00:00.000Z",
        }
    }

    pub fn import(&self, dir: &Path) -> Outcome {
        self.try_import(dir).unwrap()
    }

    pub fn try_import(&self, dir: &Path) -> Result<Outcome> {
        let conn = self.device.storage().connection();
        import::import(
            conn,
            self.device.data_dir(),
            dir,
            &policy(&self.policy),
            NOW_MS,
        )
    }

    /// Write the container `name` with `records` and have it refused. Returns the message.
    pub fn refused(&self, name: &str, records: &[&Value]) -> String {
        let dir = self.path(name);
        self.container(records, None).write(&dir);
        let outcome = self.import(&dir);
        assert_eq!(outcome.decision, "rejected", "{name}: {}", outcome.message);
        outcome.message
    }

    /// Write the container `name` with `records` and have it accepted. Returns its manifest.
    pub fn receive(&self, name: &str, records: &[&Value], previous: Option<&Value>) -> Value {
        let dir = self.path(name);
        let manifest = self.container(records, previous).write(&dir);
        let outcome = self.import(&dir);
        assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
        manifest
    }

    pub fn derive(&mut self, grant: &Value) -> Result<Derived> {
        self.derive_at(grant, NOW_MS)
    }

    pub fn derive_at(&mut self, grant: &Value, now_millis: i64) -> Result<Derived> {
        self.derive_by("issuer", "kw001.json", grant, now_millis)
    }

    /// With the issuer directory `issuer`, into the file `out`.
    pub fn derive_by(
        &mut self,
        issuer: &str,
        out: &str,
        grant: &Value,
        now_millis: i64,
    ) -> Result<Derived> {
        let by = By {
            issuer: &IssuerDir::open(&self.path(issuer)).unwrap(),
            identity: &IdentityDir::open(&self.path("identity")).unwrap(),
            policy: &policy(&self.policy),
        };
        let out = self.path(out);
        derive::derive(&mut self.device, &digest(grant), &by, &out, now_millis)
    }
}
