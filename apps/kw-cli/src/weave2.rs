// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2`: exchange with other operators through `weave-record/2` containers (ADR 0015).

use crate::args::*;
use crate::io::*;
use crate::weave::{intake, print_issuer, weave_error};
use anyhow::{Result, anyhow, bail};
use kw_bridge_weave::export::{ExportOptions, ExportScope};
use kw_bridge_weave::v2::{Publisher, export_container};
use kw_weave_intake::v2::derive::{self, By};
use kw_weave_intake::v2::identity::{self, Changed, IdentityDir, Log, Reason, Recovery, Use};
use kw_weave_intake::v2::recovery::RecoveryPath;
use kw_weave_intake::v2::{Policy, carry, import};
use kw_weave_intake::{fsio, issuer};
use std::path::Path;

/// Larger than any log of 1,024 events.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

pub fn run(cli: &Cli, cmd: &Weave2Cmd) -> Result<()> {
    match cmd {
        Weave2Cmd::Identity { cmd } => run_identity(cli, cmd),
        Weave2Cmd::Export { .. } => export(cli, cmd),
        Weave2Cmd::Import { input, policy } => {
            let policy = intake(Policy::read(policy))?;
            let (device, now) = open_millis(&cli.data_dir)?;
            let conn = device.storage().connection();
            let outcome = intake(import::import(conn, device.data_dir(), input, &policy, now))?;
            match outcome.code {
                Some(code) => complain!("kw error: [{code}] {}", outcome.message),
                None => say!("{}", outcome.message),
            }
            say!("decision: {}", outcome.decision);
            if let Some(id) = &outcome.import_id {
                say!("import id: {id}");
            }
            if let Some(digest) = &outcome.manifest_digest {
                say!("manifest: {digest}");
            }
            if let Some(chain) = &outcome.chain {
                say!("chain: {chain}");
                if chain == "new chain head" {
                    complain!(
                        "kw notice: NEW CHAIN HEAD: this origin already had a chain; this \
                         container does not extend it and now stands as a separate head"
                    );
                }
            }
            if outcome.exit != 0 {
                finish(outcome.exit);
            }
            Ok(())
        }
        Weave2Cmd::Verify { import_id, policy } => {
            let policy = intake(Policy::read(policy))?;
            let (device, now) = open_millis(&cli.data_dir)?;
            let conn = device.storage().connection();
            let verdict = intake(import::verify(
                conn,
                device.data_dir(),
                import_id,
                &policy,
                now,
            ))?;
            say!("{import_id}: {}", verdict.summary());
            if !verdict.accepted {
                finish(1);
            }
            Ok(())
        }
        Weave2Cmd::Grants { policy } => {
            let policy = intake(Policy::read(policy))?;
            let (device, now) = open_millis(&cli.data_dir)?;
            let views = intake(derive::list(&device, &policy, now))?;
            if cli.json {
                return print_json(&views);
            }
            for view in views {
                say!(
                    "{} {}/{} {}",
                    view.digest,
                    view.origin_project,
                    view.origin_instance,
                    view.id
                );
                say!("  verdict: {}", view.verdict);
                say!("  granter: {} ({})", view.granter, view.granter_type);
                say!("  grantee: {}", view.grantee);
                say!(
                    "  kinds: {}  actions: {}",
                    view.kinds.join(","),
                    view.actions.join(",")
                );
                for line in &view.scope {
                    say!("  scope: {line}");
                }
                say!("  until: {}", view.valid_until.as_deref().unwrap_or("-"));
                for digest in &view.revoked_by {
                    say!("  named as revoked by {digest}");
                }
                if let Some(envelope_id) = &view.derived_as {
                    say!("  derived as capability {envelope_id}");
                }
            }
            Ok(())
        }
        Weave2Cmd::Issuer { cmd } => issuer_init(cli, cmd),
        Weave2Cmd::Grant {
            cmd:
                Weave2GrantCmd::Derive {
                    grant,
                    issuer_dir,
                    identity,
                    policy,
                    out,
                },
        } => {
            let policy = intake(Policy::read(policy))?;
            let (mut device, now) = open_millis(&cli.data_dir)?;
            let by = By {
                issuer: &intake(issuer::IssuerDir::open(issuer_dir))?,
                identity: &intake(IdentityDir::open(identity))?,
                policy: &policy,
            };
            let derived = intake(derive::derive(&mut device, grant, &by, out, now))?;
            crate::weave::print_derived(&derived);
            Ok(())
        }
    }
}

fn export(cli: &Cli, cmd: &Weave2Cmd) -> Result<()> {
    let Weave2Cmd::Export {
        identity,
        out,
        scope,
        new_chain,
        max_records,
        carry_received,
        policy,
    } = cmd
    else {
        unreachable!("called for export only")
    };
    let scope = match scope.as_str() {
        "ledger" => ExportScope::Ledger,
        "receipts" => ExportScope::Receipts,
        other => bail!("unknown --scope `{other}` (expected ledger or receipts)"),
    };
    let policy = policy.as_deref().map(Policy::read).transpose();
    let policy = intake(policy)?;
    let dir = intake(IdentityDir::open(identity))?;
    let log = dir.log();
    let (mut device, now) = open_millis(&cli.data_dir)?;
    let carry_received = if *carry_received {
        intake(carry::carried(&device))?
    } else {
        Vec::new()
    };
    // What this device wrote has to be valid for somebody who trusts this identity, and for what
    // is carried also the operator's other trust.
    let judge = match policy {
        Some(policy) => policy.with_own(log.identity(), log.inception()),
        None => Policy::for_own(log.identity(), log.inception()),
    };
    let judge = intake(judge.at(now, &[]))?;
    let publisher = Publisher {
        identity: log.identity(),
        class: log.class(),
        log: log.files(),
        event: log.head(),
        manifest_key: intake(dir.key(Use::Export))?,
        judge: &|files| judge.files(files),
    };
    let options = ExportOptions {
        scope,
        new_chain: *new_chain,
        max_records_per_container: max_records.unwrap_or(5000),
        carry_received,
        ..Default::default()
    };
    let summary = export_container(&mut device, &publisher, out, &options)
        .map_err(|e| weave_error("weave2 export", e))?;
    say!(
        "exported {} records to {} ({} container(s))",
        summary.records,
        summary.path.display(),
        summary.containers.len()
    );
    if let Some(last) = summary.containers.last()
        && summary.containers.len() > 1
    {
        say!("split chain last container: {}", last.display());
    }
    say!("manifest: {}", summary.manifest_digest);
    if let Some(previous) = summary.previous_manifest_digest {
        say!("previous manifest: {previous}");
    }
    if summary.new_chain {
        match summary.previous_chain_tip {
            Some(tip) => say!("new manifest chain started; previous chain tip: {tip}"),
            None => say!("new manifest chain started (no previous chain)"),
        }
    }
    Ok(())
}

fn print_log(log: &Log) {
    say!("identity: {}", log.identity());
    say!("class: {}", log.class());
    say!("inception: {}", log.inception());
    say!("head: {} ({})", log.head(), log.last_event());
    say!("recovery key: {}", log.recovery());
    say!("anchor for the policy of others: {}", identity::anchor(log));
}

fn print_changed(path: &Path, changed: &Changed) {
    if changed.finished_interrupted {
        say!("an interrupted change was finished; no new one was made");
    }
    say!("identity directory (0700): {}", path.display());
    print_log(&changed.log);
}

const TELL: &str = "next: give the log (`kw weave2 identity show --log-out`) to everyone who trusts \
                    this identity; until then they may accept the old keys. The next export has it, \
                    too, if this is an identity for exports that has not ended";

fn run_identity(cli: &Cli, cmd: &Weave2IdentityCmd) -> Result<()> {
    let (_, now) = clock()?;
    match cmd {
        Weave2IdentityCmd::Init {
            out,
            used,
            recovery_out,
            passphrase_file,
        } => {
            let used = match used {
                Weave2Use::Export => Use::Export,
                Weave2Use::Issuer => Use::Issuer,
            };
            let passphrase = passphrase(
                passphrase_file.as_deref(),
                "passphrase for the new recovery file of the identity",
                true,
            )?;
            let recovery = RecoveryPath::new(recovery_out, passphrase);
            let changed = intake(identity::init(out, used, &recovery, &cli.data_dir, now))?;
            print_changed(out, &changed);
            say!("recovery file: {}", recovery_out.display());
            say!("Keep the recovery file away from this machine, in more than one copy.");
            say!("Give the anchor to others through a channel that does not depend on these keys.");
        }
        Weave2IdentityCmd::Show { dir, log_out } => {
            let dir = intake(IdentityDir::open(dir))?;
            print_log(dir.log());
            if let Some(out) = log_out {
                write(out, &dir.log().to_bytes())?;
                say!("log: {}", out.display());
            }
        }
        Weave2IdentityCmd::Rotate {
            dir,
            compromised_since,
        } => {
            let since = millis(compromised_since.as_deref())?;
            print_changed(dir, &intake(identity::rotate(dir, since, now))?);
            say!("{TELL}");
        }
        Weave2IdentityCmd::Recover {
            dir,
            key,
            recovery_out,
            reason,
            since,
        } => {
            let since = millis(since.as_deref())?;
            let reason = match (reason, since) {
                (Weave2Reason::Planned, None) => Reason::Planned,
                (Weave2Reason::Planned, Some(_)) => {
                    bail!("--since does not go with --reason planned")
                }
                (_, None) => bail!("--since is required: from when on is nothing to be believed?"),
                (Weave2Reason::KeyCompromise, Some(since)) => Reason::KeyCompromise { since },
                (Weave2Reason::AlgorithmFailure, Some(since)) => Reason::AlgorithmFailure { since },
            };
            let (recovery, passphrase) = open_recovery(cli, dir, key, now)?;
            let next = RecoveryPath::new(recovery_out, passphrase);
            let changed = intake(identity::recover(recovery, reason, &next))?;
            print_changed(dir, &changed);
            if !changed.finished_interrupted {
                say!("new recovery file: {}", recovery_out.display());
            }
            say!("Destroy every copy of the old recovery file: a second use would be a conflict.");
            say!("{TELL}");
        }
        Weave2IdentityCmd::End { dir, key } => {
            let (recovery, _) = open_recovery(cli, dir, key, now)?;
            print_changed(dir, &intake(identity::end(recovery))?);
            say!("Destroy every copy of the recovery file.");
            say!("{TELL}");
        }
    }
    Ok(())
}

fn millis(time: Option<&str>) -> Result<Option<i64>> {
    Ok(parse_unix(time)?.map(|seconds| seconds.saturating_mul(1000)))
}

fn open_recovery<'a>(
    cli: &'a Cli,
    dir: &'a Path,
    key: &Weave2RecoveryKey,
    now_millis: i64,
) -> Result<(Recovery<'a>, zeroize::Zeroizing<String>)> {
    let newer_log = key
        .log
        .as_deref()
        .map(|path| Log::parse(&fsio::read_regular(path, MAX_LOG_BYTES)?))
        .transpose();
    let newer_log = intake(newer_log)?;
    let passphrase = passphrase(
        key.passphrase_file.as_deref(),
        "passphrase of the recovery file",
        false,
    )?;
    let opened = intake(RecoveryPath::new(&key.recovery, passphrase.clone()).open())?;
    let recovery = Recovery {
        path: dir,
        opened,
        newer_log,
        data_dir: &cli.data_dir,
        now_millis,
    };
    Ok((recovery, passphrase))
}

fn issuer_init(cli: &Cli, cmd: &Weave2IssuerCmd) -> Result<()> {
    let Weave2IssuerCmd::Init {
        out,
        adopt,
        label,
        recovery_out,
        passphrase_file,
        suite,
        valid_until,
    } = cmd;
    let registration = issuer::Registration {
        label,
        accept_classical_provenance: false,
        weave_2: true,
        valid_until: parse_unix(valid_until.as_deref())?,
        declaration_out: None,
    };
    let (mut device, now) = open_now(&cli.data_dir)?;
    let report = match (adopt, out, recovery_out) {
        (Some(dir), _, _) => intake(issuer::adopt(&mut device, dir, &registration, now))?,
        (None, Some(dir), Some(recovery_out)) => {
            let suite = suite
                .as_deref()
                .map_or(Ok(kw_crypto::Suite::MlDsa87EcdsaP384), parse_suite)?;
            let passphrase = passphrase(
                passphrase_file.as_deref(),
                "passphrase for the new recovery file of the issuer",
                true,
            )?;
            let sink = kw_kernel::RecoveryFile::new(recovery_out, passphrase);
            let report = intake(issuer::init(
                &mut device,
                dir,
                suite,
                None,
                &sink,
                &registration,
                now,
            ))?;
            say!("recovery file: {}", recovery_out.display());
            report
        }
        _ => {
            return Err(anyhow!(
                "--out and --recovery-out, or --adopt, are required"
            ));
        }
    };
    print_issuer(&report);
    Ok(())
}
