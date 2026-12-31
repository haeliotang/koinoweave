// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave`: exchange with other operators through `weave-record/1` containers.

use crate::args::*;
use crate::io::*;
use anyhow::{Result, anyhow};
use kw_bridge_weave::sidecar::{self, BindingStatus};
use kw_contract::BindingRole;
use kw_kernel::Device;
use kw_weave_intake::{derive, grants, import, issuer, keyset, retired, store};
use std::path::Path;

/// Errors of the weave bridge. The codes J2b added (ADR 0007, "Error codes") are printed as
/// `kw error: [KWW-xxxx] ...`; the J1a export errors keep their J1a wording (ADR 0006).
fn weave_error(context: &str, error: kw_bridge_weave::WeaveError) -> anyhow::Error {
    let code = error.code();
    if kw_bridge_weave::error::codes::ALL.contains(&code) {
        anyhow!("[{code}] {context}: {error}")
    } else {
        anyhow!("{context}: {error}")
    }
}

fn intake<T>(result: kw_weave_intake::Result<T>) -> Result<T> {
    result.map_err(|e| anyhow!("{e}"))
}

pub fn print_issuer(report: &issuer::IssuerReport) {
    if report.finished_interrupted {
        say!("an interrupted change of keys was finished; no new one was made");
    }
    say!("issuer directory (0700): {}", report.path.display());
    say!("identity_id: {}", report.identity_id);
    say!("key_id: {}", report.key_id);
    say!("key_epoch: {}", report.key_epoch);
    say!("suite: {}", report.suite);
    say!("wr_key_id: {}", report.wr_key_id);
    say!("policy digest: {}", report.policy_digest);
    if !report.registered {
        say!("next: `kw weave issuer init --adopt`, this device does not know the issuer");
    }
    if let Some(path) = &report.declaration_path {
        say!("self-signed declaration: {}", path.display());
        say!("Have the owner run `kw weave owner cosign-program`, then `kw weave issuer ingest`.");
    }
}

/// What is left to do after a rotation or recovery.
pub fn print_issuer_change(report: &issuer::IssuerReport) {
    if report.registered {
        say!(
            "next: `kw identity export --identity-id {}`, and import the records on every other \
             device that trusts this issuer",
            report.identity_id
        );
    }
}

/// Whether the key of an imported container belongs to a known identity, by the sidecar beside
/// it. Only information: the decision about the container never depends on it.
fn print_binding(device: &Device, input: &Path, outcome: &import::Outcome) -> Result<()> {
    let conn = device.storage().connection();
    let Some(import_id) = &outcome.import_id else {
        return Ok(());
    };
    let Some(status) = intake(import::binding(conn, device.data_dir(), input, import_id))? else {
        return Ok(());
    };
    match status {
        BindingStatus::Established {
            identity_id,
            role,
            pinned,
        } => say!(
            "binding: ESTABLISHED the container is signed by the {} key of {identity_id} ({})",
            match role {
                BindingRole::Device => "device",
                BindingRole::Issuer => "issuer",
            },
            if pinned {
                "pinned here"
            } else {
                "not pinned here"
            }
        ),
        BindingStatus::NotEstablished { reason } => say!("binding: NOT_ESTABLISHED ({reason})"),
    }
    Ok(())
}

pub fn run(cli: &Cli, cmd: &WeaveCmd) -> Result<()> {
    match cmd {
        WeaveCmd::Export {
            out,
            scope,
            new_chain,
            max_records,
            carry_received,
        } => {
            let mut device = open(&cli.data_dir)?;
            let carry_received = if *carry_received {
                kw_weave_intake::carry::carried(&device).map_err(|e| anyhow!("{e}"))?
            } else {
                Vec::new()
            };
            let scope = match scope.as_str() {
                "ledger" => kw_bridge_weave::export::ExportScope::Ledger,
                "receipts" => kw_bridge_weave::export::ExportScope::Receipts,
                other => {
                    anyhow::bail!("unknown --scope `{other}` (expected ledger or receipts)")
                }
            };
            let summary = kw_bridge_weave::export_container(
                &mut device,
                out,
                &kw_bridge_weave::ExportOptions {
                    scope,
                    new_chain: *new_chain,
                    max_records_per_container: max_records.unwrap_or(5000),
                    carry_received,
                    ..Default::default()
                },
            )
            .map_err(|e| weave_error("weave export", e))?;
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
            for container in &summary.containers {
                let binding = sidecar::path_of(container);
                if binding.exists() {
                    say!(
                        "key binding, to go with the container: {}",
                        binding.display()
                    );
                }
            }
            if let Some(previous) = summary.previous_manifest_digest {
                say!("previous manifest: {previous}");
            }
            if summary.new_chain {
                match summary.previous_chain_tip {
                    Some(tip) => {
                        say!("new manifest chain started; previous chain tip: {tip}")
                    }
                    None => say!("new manifest chain started (no previous chain)"),
                }
            }
        }
        WeaveCmd::Owner { cmd } => match cmd {
            OwnerCmd::Init { out, keyset_out } => {
                let keyset_out = keyset_out
                    .clone()
                    .unwrap_or_else(|| out.with_extension("keyset"));
                let now =
                    kw_bridge_weave::wr::now_ts().map_err(|e| anyhow::anyhow!("timestamp: {e}"))?;
                let init = kw_bridge_weave::owner::init_owner(out, &keyset_out, &now)
                    .map_err(|e| anyhow::anyhow!("weave owner init: {e}"))?;
                say!("owner key id: {}", init.owner_key_id);
                say!(
                    "private owner key (0600): {}",
                    init.owner_key_path.display()
                );
                say!("owner declaration: {}", init.declaration_path.display());
                say!(
                    "keyset to hand to the receiver: {}",
                    init.keyset_path.display()
                );
                say!(
                    "Move the owner key off this machine; give only the keyset directory to the receiver."
                );
            }
            OwnerCmd::Cosign { owner_dir, replace } => {
                let device = open(&cli.data_dir)?;
                let now =
                    kw_bridge_weave::wr::now_ts().map_err(|e| anyhow::anyhow!("timestamp: {e}"))?;
                let result = kw_bridge_weave::owner::cosign_device(
                    owner_dir,
                    device.data_dir(),
                    &device,
                    &now,
                    *replace,
                )
                .map_err(|e| anyhow::anyhow!("weave owner cosign: {e}"))?;
                say!("owner key id: {}", result.owner_key_id);
                say!("device key id: {}", result.device_key_id);
                say!("device declaration: {}", result.declaration_path.display());
            }
            OwnerCmd::CosignProgram {
                owner_dir,
                declaration,
                out,
            } => {
                // The declaration comes back from another machine: it is opened as every
                // received file is (K3), so a FIFO or a link is refused, never waited on.
                let bytes = kw_weave_intake::fsio::read_regular(
                    declaration,
                    kw_weave_intake::MAX_DECLARATION_BYTES,
                )
                .map_err(|e| anyhow!("{e}"))?;
                let result = kw_bridge_weave::owner::cosign_program(owner_dir, &bytes)
                    .map_err(|e| weave_error("weave owner cosign-program", e))?;
                kw_weave_intake::fsio::write_new(out, &result.bytes).map_err(|e| anyhow!("{e}"))?;
                say!("owner key id: {}", result.owner_key_id);
                say!("program key id: {}", result.program_key_id);
                say!("co-signed declaration: {}", out.display());
            }
        },
        other => run_intake(cli, other)?,
    }
    Ok(())
}

fn print_outcome(outcome: &kw_weave_intake::import::Outcome) {
    match outcome.code {
        Some(code) if outcome.exit != 0 && outcome.decision != "pending" => {
            complain!("kw error: [{code}] {}", outcome.message)
        }
        _ => say!("{}", outcome.message),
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
        // A container without `previous` starting a second head of an origin that already has
        // one is accepted (exit 0) but deserves the same attention as a fork (exit 4).
        if chain == "new chain head" {
            complain!(
                "kw notice: NEW CHAIN HEAD: this origin already had a chain; this container does \
                 not extend it and now stands as a separate head"
            );
        }
    }
    for key in &outcome.simulated {
        say!(
            "would need trusted: {} ({}) declared by {}",
            key.key_id,
            key.key_type,
            key.record_digest
        );
    }
}

/// Off unless accepted, before the device is opened (ADR 0014).
fn accept_retired(accepted: bool) -> Result<retired::RetiredV1Accepted> {
    intake(retired::check(accepted))
}

fn run_intake(cli: &Cli, cmd: &WeaveCmd) -> Result<()> {
    match cmd {
        WeaveCmd::Keyset { cmd } => {
            let (device, now) = open_now(&cli.data_dir)?;
            let conn = device.storage().connection();
            let layout = store::Layout::new(device.data_dir());
            intake(layout.ensure())?;
            match cmd {
                KeysetCmd::Add { file } => {
                    let bytes = kw_weave_intake::fsio::read_regular(
                        file,
                        kw_weave_intake::MAX_DECLARATION_BYTES,
                    )
                    .map_err(|e| anyhow!("{e}"))?;
                    let print = keyset::fingerprint(&bytes);
                    match intake(keyset::add_audited(conn, &layout, &bytes, now))? {
                        keyset::Added::Added {
                            key_id,
                            key_type,
                            file,
                        } => {
                            say!("added {key_id} ({key_type}) as {file}");
                            say!("fingerprint: {print}");
                        }
                        keyset::Added::AlreadyPresent { key_id } => {
                            say!("{key_id} is already in the keyset (identical bytes)");
                            say!("fingerprint: {print}");
                        }
                    }
                }
                KeysetCmd::List => {
                    for (file, key_id, key_type) in intake(keyset::list(&layout))? {
                        say!("{key_id}\t{key_type}\t{file}");
                    }
                }
                KeysetCmd::Remove { key_id } => {
                    let (file, print) = intake(keyset::remove_audited(conn, &layout, key_id, now))?;
                    say!("removed {key_id} ({file})");
                    say!("fingerprint: {print}");
                }
            }
        }
        WeaveCmd::Pending {
            cmd:
                PendingCmd::Promote {
                    import_id,
                    accept_retired: accepted,
                },
        } => {
            let accepted = accept_retired(*accepted)?;
            let (device, now) = open_now(&cli.data_dir)?;
            let outcome = intake(import::promote(
                device.storage().connection(),
                device.data_dir(),
                import_id,
                now,
                accepted,
            ))?;
            print_outcome(&outcome);
            if outcome.exit != 0 {
                finish(outcome.exit);
            }
        }
        WeaveCmd::Pending { cmd } => {
            let (device, now) = open_now(&cli.data_dir)?;
            let conn = device.storage().connection();
            match cmd {
                PendingCmd::List => {
                    for entry in intake(import::pending_list(conn))? {
                        say!(
                            "{} manifest {} origin {}/{}",
                            entry.import.import_id,
                            entry.import.manifest_digest,
                            entry.import.origin_project,
                            entry.import.origin_instance
                        );
                        for key in entry.keys {
                            say!("  would need trusted: {} ({})", key.key_id, key.key_type);
                        }
                    }
                }
                PendingCmd::Promote { .. } => unreachable!("handled above"),
                PendingCmd::Drop { import_id } => {
                    intake(import::pending_drop(
                        conn,
                        device.data_dir(),
                        import_id,
                        now,
                    ))?;
                    say!("dropped {import_id}");
                }
            }
        }
        WeaveCmd::Import {
            input,
            accept_retired: accepted,
        } => {
            let accepted = accept_retired(*accepted)?;
            let (device, now) = open_now(&cli.data_dir)?;
            let outcome = intake(import::import(
                device.storage().connection(),
                device.data_dir(),
                input,
                now,
                accepted,
            ))?;
            print_outcome(&outcome);
            print_binding(&device, input, &outcome)?;
            if outcome.exit != 0 {
                finish(outcome.exit);
            }
        }
        WeaveCmd::Verify { import_id } => {
            let device = open(&cli.data_dir)?;
            let result = intake(import::verify(
                device.storage().connection(),
                device.data_dir(),
                import_id,
            ))?;
            if result.reproduced() {
                say!("reproduced: {import_id}");
            } else {
                complain!(
                    "kw error: [{}] {import_id}: not reproduced (stored bytes {}, report {})",
                    kw_weave_intake::error::codes::VERIFY_NOT_REPRODUCED,
                    if result.content_matches {
                        "match"
                    } else {
                        "differ"
                    },
                    if result.report_matches {
                        "matches"
                    } else {
                        "differs"
                    }
                );
                finish(1);
            }
        }
        WeaveCmd::Grants => {
            let (device, now_millis) = open_millis(&cli.data_dir)?;
            let views = intake(grants::list_at_millis(&device, now_millis))?;
            if cli.json {
                print_json(&views)?;
            } else {
                for view in views {
                    say!(
                        "{} {}/{} {}",
                        view.digest,
                        view.origin_project,
                        view.origin_instance,
                        view.id
                    );
                    say!(
                        "  granter: {} (actor type {}){}",
                        view.granter_key.as_deref().unwrap_or("-"),
                        view.granter_actor_type.as_deref().unwrap_or("-"),
                        if view.single_human_signature {
                            ", single human signature"
                        } else {
                            ""
                        }
                    );
                    say!(
                        "  grantee: {}  kinds: {}  actions: {}",
                        view.grantee.as_deref().unwrap_or("-"),
                        view.kinds.join(","),
                        view.actions.join(",")
                    );
                    say!(
                        "  window: {} .. {}{}",
                        view.valid_from.as_deref().unwrap_or("-"),
                        view.valid_until.as_deref().unwrap_or("-"),
                        if view.expired { " (expired)" } else { "" }
                    );
                    for revocation in &view.revoked_by {
                        say!(
                            "  revoked by {} ({}), effective_at {}",
                            revocation.id,
                            revocation.digest,
                            revocation.effective_at.as_deref().unwrap_or("-")
                        );
                    }
                    if view.same_id_different_bytes {
                        say!(
                            "  same id, different bytes: no grant under this id is derived or carried"
                        );
                    }
                    for line in &view.erasure_attested {
                        say!("  erasure attested: {line}");
                    }
                    if let Some(envelope_id) = &view.derived_as {
                        say!(
                            "  derived as capability {envelope_id} (admission {})",
                            view.derived_admission.as_deref().unwrap_or("-")
                        );
                    }
                    match &view.refusal {
                        None if view.derivable => say!("  derivable: yes"),
                        Some(reason) => say!("  derivable: no {reason}"),
                        None => say!("  derivable: no"),
                    }
                }
            }
        }
        WeaveCmd::Issuer { cmd } => match cmd {
            IssuerCmd::Init { .. } => issuer_init(cli, cmd)?,
            IssuerCmd::Ingest { file } => {
                let (device, now) = open_now(&cli.data_dir)?;
                // The same opening as every received file (K3): no link followed, no FIFO
                // waited on.
                let bytes = intake(kw_weave_intake::fsio::read_regular(
                    file,
                    kw_weave_intake::MAX_DECLARATION_BYTES,
                ))?;
                let digest = intake(issuer::ingest(&device, &bytes, now))?;
                say!("issuer declaration ingested: {digest}");
            }
        },
        WeaveCmd::Grant { cmd } => match cmd {
            GrantCmd::Derive {
                grant,
                issuer_dir,
                out,
                accept_retired: accepted,
            } => {
                let accepted = accept_retired(*accepted)?;
                let (mut device, now_millis) = open_millis(&cli.data_dir)?;
                let issuer = intake(issuer::IssuerDir::open(issuer_dir))?;
                let derived = intake(derive::derive_at_millis(
                    &mut device,
                    grant,
                    &issuer,
                    out,
                    now_millis,
                    accepted,
                ))?;
                say!("grant: {}", derived.grant_digest);
                say!(
                    "capability: {} ({})",
                    derived.envelope_id,
                    derived.capability_digest
                );
                say!("admission: {}", derived.outcome);
                say!("written: {}", derived.out.display());
                if derived.authority_state.as_str() != "ACTIVE" {
                    warn(&format!(
                        "the authority of this capability is {}; it cannot be used now",
                        derived.authority_state.as_str()
                    ));
                }
            }
        },
        WeaveCmd::Export { .. } | WeaveCmd::Owner { .. } => unreachable!("handled by the caller"),
    }
    Ok(())
}

fn issuer_init(cli: &Cli, cmd: &IssuerCmd) -> Result<()> {
    let IssuerCmd::Init {
        out,
        adopt,
        label,
        recovery_out,
        passphrase_file,
        suite,
        adopt_wr_key,
        accept_classical_provenance,
        declaration_out,
        valid_until,
    } = cmd
    else {
        unreachable!("called for init only")
    };
    let path = adopt
        .as_ref()
        .or(out.as_ref())
        .ok_or_else(|| anyhow!("--out or --adopt is required"))?;
    let registration = issuer::Registration {
        label,
        accept_classical_provenance: *accept_classical_provenance,
        valid_until: parse_unix(valid_until.as_deref())?,
        declaration_out: declaration_out.as_deref(),
    };
    let (mut device, now) = open_now(&cli.data_dir)?;
    let report = if adopt.is_some() {
        intake(issuer::adopt(&mut device, path, &registration, now))?
    } else {
        let recovery_out = recovery_out
            .as_ref()
            .ok_or_else(|| anyhow!("--recovery-out is required"))?;
        let suite = suite
            .as_deref()
            .map_or(Ok(kw_crypto::Suite::MlDsa87EcdsaP384), parse_suite)?;
        let passphrase = passphrase(
            passphrase_file.as_deref(),
            "passphrase for the new recovery file of the issuer",
            true,
        )?;
        let report = intake(issuer::init(
            &mut device,
            path,
            suite,
            adopt_wr_key.as_deref(),
            &kw_kernel::RecoveryFile::new(recovery_out, passphrase),
            &registration,
            now,
        ))?;
        say!("recovery file: {}", recovery_out.display());
        report
    };
    print_issuer(&report);
    Ok(())
}
