// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `fixtures/weave-record-2`: a grant as another project would send it, and the export of a
//! device that derived from it. Other implementations can check them without this code.
//!
//! The keys were thrown away, so the samples cannot be made again byte for byte. To replace them,
//! run this test with `KW_WRITE_WEAVE_2_SAMPLES=1` and an empty directory there.

mod common;
mod support;
#[path = "support/v2.rs"]
mod v2;

use kw_bridge_weave::export::ExportOptions;
use kw_bridge_weave::v2::{Publisher, export_container};
use kw_weave_intake::v2::identity::{IdentityDir, Use, init};
use kw_weave_intake::v2::{Policy, carry, derive, import};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use v2::*;

fn samples() -> std::path::PathBuf {
    common::repo().join("fixtures/weave-record-2")
}

fn write(to: &Path) {
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    world.receive("received", &[&evidence, &grant], None);
    world.derive(&grant).unwrap();

    let own = world.path("own");
    let recovery = recovery_path(world.root(), "own");
    init(&own, Use::Export, &recovery, &world.path("dev"), NOW_MS).unwrap();
    let own = IdentityDir::open(&own).unwrap();
    let log = own.log();
    let anchor = json!({"head": null, "identity": log.identity(), "inception": log.inception()});
    let policy_value = policy_of(&[world.human.anchor(), world.publisher.anchor(), anchor]);
    let judge = policy(&policy_value).at(NOW_MS, &[]).unwrap();
    let publisher = Publisher {
        identity: log.identity(),
        class: log.class(),
        log: log.files(),
        event: log.head(),
        manifest_key: own.key(Use::Export).unwrap(),
        judge: &|files| judge.files(files),
    };
    let options = ExportOptions {
        carry_received: carry::carried(&world.device).unwrap(),
        ..Default::default()
    };
    let out = world.path("exported");
    export_container(&mut world.device, &publisher, &out, &options).unwrap();
    for name in ["received", "exported"] {
        support::copy_dir(&world.path(name), &to.join(name));
    }
    fs::copy(world.path("kw001.json"), to.join("capability.json")).unwrap();
    let text = serde_json::to_string_pretty(&policy_value).unwrap();
    fs::write(to.join("policy.json"), text + "\n").unwrap();
}

#[test]
fn the_samples_are_accepted() {
    let dir = samples();
    if std::env::var_os("KW_WRITE_WEAVE_2_SAMPLES").is_some() {
        write(&dir);
    }
    let policy = Policy::read(&dir.join("policy.json")).unwrap();
    let world = World::new();
    let conn = world.device.storage().connection();
    for name in ["received", "exported"] {
        let data = world.device.data_dir();
        let outcome = import::import(conn, data, &dir.join(name), &policy, NOW_MS).unwrap();
        assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
    }
    let grants = derive::list(&world.device, &policy, NOW_MS).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].verdict, "valid");
    let capability: Value =
        serde_json::from_slice(&fs::read(dir.join("capability.json")).unwrap()).unwrap();
    let text = capability.to_string();
    assert!(
        text.contains(&derive::source_digest(&grants[0].digest)),
        "{text}"
    );
}

/// The value in `docs/protocols/kw-001-capability-0.2.md`, which Axioweave computes, too.
#[test]
fn the_source_digest_is_the_agreed_one() {
    let grant = "sha384:eeb6baa6a7ac748e2c825230cb4299aa2ba02408bbaadd93\
                 82218e628f2660bdc616f036d63814c9bbe73aa2c1b1c97b";
    assert_eq!(
        derive::source_digest(grant),
        "sha256:556c3092832fcfa93a7839db52d4acbf3a9268c0c397f30a99dac9d72d628abe"
    );
}
