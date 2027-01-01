// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's own weave identities, and what the device exports with them (ADR 0015).

mod common;
mod support;
#[path = "support/v2.rs"]
mod v2;

use kw_bridge_weave::error::WeaveError;
use kw_bridge_weave::export::{ExportOptions, ExportSummary};
use kw_bridge_weave::v2::{Publisher, export_container};
use kw_kernel::Device;
use kw_weave_intake::Result;
use kw_weave_intake::error::codes;
use kw_weave_intake::v2::identity::{
    Changed, IdentityDir, Log, Reason, Recovery, Use, end, init, recover, rotate,
};
use kw_weave_intake::v2::{Policy, carry, import};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::LazyLock;
use support::{code_of, copy_dir};
use tempfile::TempDir;
use v2::*;

/// `own`, an identity for exports with `own.recovery`.
static OWN: LazyLock<TempDir> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let recovery = recovery_path(root, "own");
    init(
        &root.join("own"),
        Use::Export,
        &recovery,
        &root.join("dev"),
        NOW_MS,
    )
    .unwrap();
    dir
});

fn own() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(OWN.path(), dir.path());
    dir
}

fn log(root: &Path) -> Log {
    IdentityDir::open(&root.join("own")).unwrap().log().clone()
}

fn recovery<'a>(root: &'a Path, path: &'a Path, file: &str) -> Recovery<'a> {
    Recovery {
        path,
        opened: recovery_path(root, file).open().unwrap(),
        newer_log: None,
        data_dir: Path::new("/nonexistent"),
        now_millis: NOW_MS,
    }
}

fn recover_own(root: &Path, file: &str, next: &str, reason: Reason) -> Result<Changed> {
    let path = root.join("own");
    recover(
        recovery(root, &path, file),
        reason,
        &recovery_path(root, next),
    )
}

fn events(log: &Log) -> Vec<String> {
    let value = |file: &Vec<u8>| serde_json::from_slice::<Value>(file).unwrap();
    let files = log.files().iter().map(value);
    files
        .map(|event| event["body"]["type"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn keys_are_private_files_of_the_class() {
    let dir = own();
    let root = dir.path();
    let opened = IdentityDir::open(&root.join("own")).unwrap();
    assert_eq!(
        (opened.log().class(), opened.used()),
        ("device", Use::Export)
    );
    assert!(opened.key(Use::Export).is_ok());
    assert_eq!(code_of(opened.key(Use::Issuer)), codes::WEAVE_IDENTITY);
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&root.join("own")), 0o700);
    assert_eq!(mode(&root.join("own.recovery")), 0o600);
    let generation = root
        .join("own")
        .join(fs::read_link(root.join("own/current")).unwrap());
    let mut names: Vec<String> = fs::read_dir(&generation)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["control.key", "log.jsonl", "manifest.key"]);
    for name in names {
        assert_eq!(mode(&generation.join(&name)), 0o600, "{name}");
    }
    // An existing directory or recovery file is not touched.
    drop(opened);
    let again = |name: &str, file: &str| {
        let path = recovery_path(root, file);
        init(
            &root.join(name),
            Use::Export,
            &path,
            &root.join("dev"),
            NOW_MS,
        )
    };
    assert_eq!(code_of(again("own", "new")), codes::WEAVE_IDENTITY);
    assert_eq!(code_of(again("new", "own")), codes::WEAVE_IDENTITY);
    assert!(!root.join("new").exists() && !root.join("new.recovery").exists());
}

#[test]
fn a_rotation_replaces_both_keys() {
    let dir = own();
    let root = dir.path();
    let path = root.join("own");
    let before = log(root);
    let old = IdentityDir::open(&path)
        .unwrap()
        .key(Use::Export)
        .unwrap()
        .key_id();
    let changed = rotate(&path, None, NOW_MS + 1000).unwrap();
    assert!(!changed.finished_interrupted);
    let opened = IdentityDir::open(&path).unwrap();
    assert_ne!(opened.key(Use::Export).unwrap().key_id(), old);
    assert_eq!(events(opened.log()), ["inception", "rotation"]);
    assert_eq!(opened.log().inception(), before.inception());
    assert_eq!(opened.log().recovery(), before.recovery());
    drop(opened);

    // The control key can be elsewhere; only a rotation needs it.
    let current = path.join(fs::read_link(path.join("current")).unwrap());
    fs::rename(current.join("control.key"), root.join("control.key")).unwrap();
    IdentityDir::open(&path).unwrap().key(Use::Export).unwrap();
    assert_eq!(code_of(rotate(&path, None, NOW_MS)), codes::WEAVE_IDENTITY);
    fs::rename(root.join("control.key"), current.join("control.key")).unwrap();
    // A compromise is not in the future.
    let error = rotate(&path, Some(NOW_MS + DAY_MS), NOW_MS).unwrap_err();
    assert!(error.message.contains("future"), "{error}");
    rotate(&path, Some(NOW_MS - DAY_MS), NOW_MS).unwrap();
    assert_eq!(events(&log(root)), ["inception", "rotation", "rotation"]);
}

#[test]
fn a_recovery_works_without_the_directory_and_once() {
    let dir = own();
    let root = dir.path();
    let path = root.join("own");
    rotate(&path, None, NOW_MS).unwrap();
    let newer = log(root);
    fs::rename(&path, root.join("lost")).unwrap();

    let mut from = recovery(root, &path, "own");
    from.newer_log = Some(newer);
    let since = NOW_MS - DAY_MS;
    let next = recovery_path(root, "second");
    recover(from, Reason::KeyCompromise { since }, &next).unwrap();
    let after = log(root);
    assert_eq!(events(&after), ["inception", "rotation", "recovery"]);

    // A repetition does nothing; the used key does nothing else ever again.
    let again = recover_own(root, "own", "second", Reason::KeyCompromise { since }).unwrap();
    assert!(again.finished_interrupted);
    let error = recover_own(root, "own", "third", Reason::Planned).unwrap_err();
    assert!(error.message.contains("used already"), "{error}");
    let error = end(recovery(root, &path, "own")).unwrap_err();
    assert!(error.message.contains("used already"), "{error}");
    assert!(!root.join("third.recovery").exists());
    assert_eq!(log(root).head(), after.head());

    // It is no success without the new recovery file, because the old one is destroyed then.
    fs::rename(root.join("second.recovery"), root.join("kept")).unwrap();
    for wrong in [false, true] {
        if wrong {
            fs::copy(root.join("own.recovery"), root.join("second.recovery")).unwrap();
        }
        let error = recover_own(root, "own", "second", Reason::KeyCompromise { since });
        let error = error.unwrap_err();
        assert!(error.message.contains("made before"), "{error}");
    }
    fs::rename(root.join("kept"), root.join("second.recovery")).unwrap();
    rotate(&path, None, NOW_MS).unwrap();
    let error = recover_own(root, "own", "third", Reason::Planned).unwrap_err();
    assert!(error.message.contains("used already"), "{error}");

    // The new file continues, also when its copy of the log is older than the directory.
    recover_own(root, "second", "fourth", Reason::Planned).unwrap();
    assert_eq!(events(&log(root)).len(), 5);
}

/// A theft that is noticed after a routine rotation: the key that is gone by then was taken, too.
#[test]
fn a_compromise_cuts_off_every_key_that_was_here_since() {
    for how in ["rotate", "recover"] {
        let dir = own();
        let root = dir.path();
        let path = root.join("own");
        let key = || {
            let opened = IdentityDir::open(&path).unwrap();
            opened.key(Use::Export).unwrap().key_id()
        };
        let first = key();
        rotate(&path, None, NOW_MS + 10 * DAY_MS).unwrap();
        let second = key();
        support::copy_dir(&path, &root.join("thief"));
        rotate(&path, None, NOW_MS + 20 * DAY_MS).unwrap();
        let third = key();
        let (since, now) = (NOW_MS + 15 * DAY_MS, NOW_MS + 30 * DAY_MS);
        if how == "rotate" {
            rotate(&path, Some(since), now).unwrap();
        } else {
            let mut from = recovery(root, &path, "own");
            from.now_millis = now;
            let next = recovery_path(root, "next");
            recover(from, Reason::KeyCompromise { since }, &next).unwrap();
        }
        let good = log(root);
        let last: Value = serde_json::from_slice(good.files().last().unwrap()).unwrap();
        let cutoffs = last["body"]["cutoffs"].as_array().unwrap();
        let keys: BTreeSet<&str> = cutoffs.iter().map(|c| c["key"].as_str().unwrap()).collect();
        assert_eq!(keys, BTreeSet::from([second.as_str(), &third]), "{how}");
        assert!(!keys.contains(first.as_str()), "it was destroyed before");

        // The thief signs with the second key, under the event that has it.
        let thief = IdentityDir::open(&root.join("thief")).unwrap();
        let judge = |at: i64| {
            Policy::for_own(good.identity(), good.inception())
                .at(at, &[])
                .unwrap()
        };
        let mut world = World::new();
        let mut export_at = |at: i64| {
            let judge = judge(at);
            let publisher = Publisher {
                identity: good.identity(),
                class: good.class(),
                log: good.files(),
                event: thief.log().head(),
                manifest_key: thief.key(Use::Export).unwrap(),
                judge: &|files| judge.files(files),
            };
            let out = world.path(&format!("forged-{at}"));
            export_container(
                &mut world.device,
                &publisher,
                &out,
                &ExportOptions::default(),
            )
        };
        assert!(export_at(now).is_err(), "{how}");
        // Only the cutoff makes the difference.
        export_at(since - 1).unwrap();
    }
}

/// Whoever is told that an identity was made has its keys, however many commands run at once.
#[test]
fn identities_made_at_once_do_not_mix() {
    for _ in 0..4 {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let made = std::thread::scope(|scope| {
            let runs = [0, 1, 2, 3].map(|n| {
                scope.spawn(move || {
                    let recovery = recovery_path(root, &format!("r{n}"));
                    let (own, dev) = (root.join("own"), root.join("dev"));
                    init(&own, Use::Export, &recovery, &dev, NOW_MS)
                })
            });
            runs.map(|run| run.join().unwrap())
        });
        let made: Vec<Changed> = made
            .into_iter()
            .filter_map(std::result::Result::ok)
            .collect();
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].log.head(), log(root).head());
    }
}

#[test]
fn a_failure_of_the_composite_suite_moves_to_the_other_one() {
    let dir = own();
    let root = dir.path();
    let since = NOW_MS - DAY_MS;
    recover_own(root, "own", "second", Reason::AlgorithmFailure { since }).unwrap();
    let opened = IdentityDir::open(&root.join("own")).unwrap();
    let id = opened.key(Use::Export).unwrap().key_id();
    assert!(id.starts_with("slhdsa-sha2-192s:"), "{id}");
}

#[test]
fn an_ended_identity_signs_nothing() {
    let dir = own();
    let root = dir.path();
    let path = root.join("own");
    end(recovery(root, &path, "own")).unwrap();
    let opened = IdentityDir::open(&path).unwrap();
    assert_eq!(events(opened.log()), ["inception", "deactivation"]);
    assert_eq!(code_of(opened.key(Use::Export)), codes::WEAVE_IDENTITY);
    drop(opened);
    assert_eq!(code_of(rotate(&path, None, NOW_MS)), codes::WEAVE_IDENTITY);
    assert!(
        end(recovery(root, &path, "own"))
            .unwrap()
            .finished_interrupted
    );
    let error = recover_own(root, "own", "next", Reason::Planned).unwrap_err();
    assert!(error.message.contains("used already"), "{error}");
}

#[test]
fn damaged_files_are_refused() {
    let dir = own();
    let root = dir.path();
    let path = root.join("own");
    let file = root.join("own.recovery");
    let good = fs::read_to_string(&file).unwrap();
    let wrong = kw_weave_intake::v2::recovery::RecoveryPath::new(
        &file,
        "not this one at all".to_owned().into(),
    );
    assert_eq!(code_of(wrong.open()), codes::WEAVE_IDENTITY);
    for (from, to) in [
        ("\"m_kib\":", "\"m_kib\": "),
        ("kw-weave-recovery-key/1", "kw-recovery-key/1"),
        ("\"class\":\"device\"", "\"class\":\"agent\""),
        ("\"aead\":", "\"more\":1,\"aead\":"),
    ] {
        let bad = good.replacen(from, to, 1);
        assert_ne!(bad, good, "{from}");
        fs::write(&file, bad).unwrap();
        assert_eq!(
            code_of(recovery_path(root, "own").open()),
            codes::WEAVE_IDENTITY,
            "{from}"
        );
    }
    fs::write(&file, &good).unwrap();
    recovery_path(root, "own").open().unwrap();

    let current = path.join(fs::read_link(path.join("current")).unwrap());
    let key = current.join("manifest.key");
    let bytes = fs::read(&key).unwrap();
    fs::write(&key, fs::read(current.join("control.key")).unwrap()).unwrap();
    assert!(
        IdentityDir::open(&path).is_err(),
        "the control key is no manifest key"
    );
    fs::write(&key, bytes).unwrap();
    let text = fs::read_to_string(current.join("log.jsonl")).unwrap();
    fs::write(
        current.join("log.jsonl"),
        text.replace("2026-11-25", "2026-11-24"),
    )
    .unwrap();
    assert_eq!(code_of(IdentityDir::open(&path)), codes::WEAVE_IDENTITY);
}

fn export(
    device: &mut Device,
    dir: &IdentityDir,
    out: &Path,
    options: &ExportOptions,
    policy: Option<Policy>,
) -> std::result::Result<ExportSummary, WeaveError> {
    let log = dir.log();
    let policy = match policy {
        Some(policy) => policy.with_own(log.identity(), log.inception()),
        None => Policy::for_own(log.identity(), log.inception()),
    };
    let judge = policy.at(NOW_MS, &[]).unwrap();
    let publisher = Publisher {
        identity: log.identity(),
        class: log.class(),
        log: log.files(),
        event: log.head(),
        manifest_key: dir.key(Use::Export).unwrap(),
        judge: &|files| judge.files(files),
    };
    export_container(device, &publisher, out, options)
}

/// A received grant goes on, with everything it rests on, to another device that knows only the
/// two anchors.
#[test]
fn a_derived_capability_is_exported_with_its_grant() {
    let keys = own();
    let own = IdentityDir::open(&keys.path().join("own")).unwrap();
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    world.receive("one", &[&evidence, &grant], None);
    world.derive(&grant).unwrap();

    let options = ExportOptions {
        carry_received: carry::carried(&world.device).unwrap(),
        ..Default::default()
    };
    let out = world.path("out");
    let data = policy(&world.policy);
    // Without trust in the person the container cannot be judged, so it is not written.
    let refused = export(&mut world.device, &own, &out, &options, None);
    assert!(refused.is_err() && !out.exists());
    let first = export(&mut world.device, &own, &out, &options, Some(data.clone())).unwrap();
    assert!(first.previous_manifest_digest.is_none());
    let grant_file = format!("records/{}.json", &digest(&grant)["sha384:".len()..]);
    assert!(out.join(&grant_file).exists());
    for entry in fs::read_dir(out.join("records")).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(
            !text.contains("axioweave.ticket-handoff\",\"labels"),
            "evidence went out"
        );
    }

    let out = world.path("out2");
    let second = export(
        &mut world.device,
        &own,
        &out,
        &ExportOptions::default(),
        None,
    );
    assert_eq!(
        second.unwrap().previous_manifest_digest,
        Some(first.manifest_digest)
    );

    let other = World::new();
    let anchor =
        json!({"head": null, "identity": own.log().identity(), "inception": own.log().inception()});
    let conn = other.device.storage().connection();
    let import = |anchors: &[Value], name: &str| {
        let policy = policy(&policy_of(anchors));
        import::import(
            conn,
            other.device.data_dir(),
            &world.path(name),
            &policy,
            NOW_MS,
        )
        .unwrap()
    };
    assert_eq!(
        import(&[world.human.anchor()], "out").code,
        Some(codes::IMPORT_UNVERIFIABLE)
    );
    for name in ["out", "out2"] {
        let outcome = import(&[world.human.anchor(), anchor.clone()], name);
        assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
    }
}

#[test]
fn only_public_records_are_carried() {
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let mut grant = world.grant(&Grant::default(), &evidence);
    grant["labels"]["sensitivity"] = "internal".into();
    sign(&mut grant, &[&world.human]);
    world.receive("one", &[&evidence, &grant], None);
    world.derive(&grant).unwrap();
    assert_eq!(
        code_of(carry::carried(&world.device)),
        codes::EXPORT_CARRY_REFUSED
    );
}

/// A device that exported the retired version continues its chain in the new one. The old manifest
/// is only bytes here: nobody signs anything of the retired version.
#[test]
fn an_export_continues_the_chain_of_the_retired_version() {
    let keys = own();
    let own = IdentityDir::open(&keys.path().join("own")).unwrap();
    let mut world = World::new();
    let root = world.root().to_path_buf();
    support::owner_ready(&mut world.device, &root);
    let options = ExportOptions::default();
    let old = world.path("old");
    let old = kw_bridge_weave::v1::export_container(&mut world.device, &old, &options).unwrap();
    let out = world.path("out");
    let new = export(&mut world.device, &own, &out, &options, None).unwrap();
    assert_eq!(new.previous_manifest_digest, Some(old.manifest_digest));
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["previous_manifest"]["format"], "weave-record/1");
    assert_eq!(
        fs::read(out.join("previous/manifest.json"))
            .unwrap()
            .trim_ascii_end(),
        fs::read(world.path("old/manifest.json"))
            .unwrap()
            .trim_ascii_end()
    );
}

/// The last export of the retired version was published, and then interrupted.
#[test]
fn an_interrupted_export_of_the_retired_version_is_continued() {
    use kw_storage::rows::weave_export_state_get;
    let keys = own();
    let own = IdentityDir::open(&keys.path().join("own")).unwrap();
    let options = ExportOptions::default();
    for published in [true, false] {
        let mut world = World::new();
        let root = world.root().to_path_buf();
        support::owner_ready(&mut world.device, &root);
        let id = world.device.wr_key_id();
        let mut old = |name: &str| {
            let out = root.join(name);
            let device = &mut world.device;
            let made = kw_bridge_weave::v1::export_container(device, &out, &options).unwrap();
            let conn = device.storage().connection();
            let state = weave_export_state_get(conn, &id, "ledger").unwrap();
            (made.manifest_digest, state.unwrap())
        };
        let (first, mut state) = old("a");
        let (second, done) = old("b");
        state.pending_manifest_digest = Some(done.last_manifest_digest);
        state.pending_manifest_canonical = Some(done.last_manifest_canonical);
        let text = |name: &str| Some(root.join(name).to_string_lossy().into_owned());
        state.pending_path = text("b");
        state.pending_temp_path = text(".b.partial");
        world.device.weave_chain_put(&state).unwrap();
        let conn = world.device.storage().connection();
        let newest = "DELETE FROM weave_export_chain_history WHERE manifest_digest = ?1";
        assert_eq!(conn.execute(newest, [&second]).unwrap(), 1);
        if !published {
            fs::rename(root.join("b"), root.join(".b.partial")).unwrap();
        }
        let out = root.join("out");
        let new = export(&mut world.device, &own, &out, &options, None).unwrap();
        let expected = if published { second } else { first };
        assert_eq!(new.previous_manifest_digest, Some(expected), "{published}");
    }
}

/// An identity of the issuer cannot sign containers, whatever it writes into the manifest.
#[test]
fn the_wrong_identity_exports_nothing() {
    let mut world = World::new();
    let dir = IdentityDir::open(&world.path("identity")).unwrap();
    let log = dir.log();
    let judge = Policy::for_own(log.identity(), log.inception())
        .at(NOW_MS, &[])
        .unwrap();
    let publisher = Publisher {
        identity: log.identity(),
        class: log.class(),
        log: log.files(),
        event: log.head(),
        manifest_key: dir.key(Use::Issuer).unwrap(),
        judge: &|files| judge.files(files),
    };
    let out = world.path("out");
    let refused = export_container(
        &mut world.device,
        &publisher,
        &out,
        &ExportOptions::default(),
    );
    assert!(refused.is_err() && !out.exists());
}

/// Every interrupted change of an identity ends as the old state or as the new one, and a
/// repetition never makes a second event.
#[cfg(feature = "test-hooks")]
mod crash {
    use super::*;
    use support::crash;

    /// Runs in a process of its own; see `support::crash`.
    #[test]
    fn child() {
        let Some(root) = std::env::var_os("KW_CHILD_ROOT") else {
            return;
        };
        let root = Path::new(&root);
        let path = root.join("own");
        match std::env::var("KW_CHILD").unwrap().as_str() {
            "init" => init(
                &path,
                Use::Export,
                &recovery_path(root, "own"),
                &root.join("dev"),
                NOW_MS,
            ),
            "rotate" => rotate(&path, None, NOW_MS),
            "recover" => recover_own(root, "own", "next", Reason::Planned),
            "end" => end(recovery(root, &path, "own")),
            other => panic!("{other}"),
        }
        .unwrap();
    }

    #[test]
    fn init_leaves_nothing_or_the_identity() {
        for point in ["N-recovery-stored", "N-dir-written", "N-dir-renamed"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            crash(root, "init", point);
            if point == "N-dir-renamed" {
                assert_eq!(events(&log(root)), ["inception"]);
                continue;
            }
            assert!(!root.join("own").exists(), "{point}");
            fs::remove_file(root.join("own.recovery")).unwrap();
            init(
                &root.join("own"),
                Use::Export,
                &recovery_path(root, "own"),
                &root.join("dev"),
                NOW_MS,
            )
            .unwrap();
        }
    }

    #[test]
    fn a_rotation_is_finished_or_made_once() {
        for (point, done) in [("G-written", false), ("G-switched", true)] {
            let dir = own();
            let root = dir.path();
            crash(root, "rotate", point);
            let changed = rotate(&root.join("own"), None, NOW_MS).unwrap();
            assert_eq!(changed.finished_interrupted, done, "{point}");
            assert_eq!(events(&log(root)), ["inception", "rotation"], "{point}");
            assert_eq!(generations(root), 1, "{point}");
        }
    }

    #[test]
    fn a_recovery_is_finished_or_made_once() {
        for (point, done) in [
            ("G-recovery-stored", false),
            ("G-written", false),
            ("G-switched", true),
        ] {
            let dir = own();
            let root = dir.path();
            crash(root, "recover", point);
            if !done {
                fs::remove_file(root.join("next.recovery")).unwrap();
            }
            let changed = recover_own(root, "own", "next", Reason::Planned).unwrap();
            assert_eq!(changed.finished_interrupted, done, "{point}");
            assert_eq!(events(&log(root)), ["inception", "recovery"], "{point}");
            // The file that is left is the one in force.
            let opened = recovery_path(root, "next").open().unwrap();
            assert_eq!(opened.key.key_id(), log(root).recovery(), "{point}");
            assert_eq!(generations(root), 1, "{point}");
        }
    }

    #[test]
    fn an_end_is_finished_or_made_once() {
        for (point, done) in [("G-written", false), ("G-switched", true)] {
            let dir = own();
            let root = dir.path();
            crash(root, "end", point);
            let path = root.join("own");
            let changed = end(recovery(root, &path, "own")).unwrap();
            assert_eq!(changed.finished_interrupted, done, "{point}");
            assert_eq!(events(&log(root)), ["inception", "deactivation"], "{point}");
        }
    }

    fn generations(root: &Path) -> usize {
        let names = fs::read_dir(root.join("own")).unwrap();
        names
            .filter(|entry| entry.as_ref().unwrap().file_name() != "current")
            .count()
    }
}
