// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw dev`: identities, capabilities and witness signatures for tests and demos. The keys lie
//! open in a directory; none of this belongs to the protocol.

use crate::args::DevCmd;
use crate::io::*;
use anyhow::{Result, anyhow, bail};
use kw_contract::{
    Action, CAPABILITY_PROTOCOL, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope,
    CapabilityGrant, CapabilitySource, Digest, IdentityChain, IdentityRecordsFile,
    MAX_ARTIFACT_BYTES, MAX_CARRIER_BYTES, PROTOCOL_VERSION, ReceiptDraft, SignatureBlock,
    SourceAssurance, SourceSystem, TimePolicy, Timestamp, new_uuid_v4, no_other_identities,
    sign_capability,
};
use kw_crypto::{Policy, SecretKey};
use kw_kernel::{parse_resource_class, parse_unit};
use kw_storage::files;
use serde_json::Value;
use std::path::Path;
use time::OffsetDateTime;

const IDENTITY_FILE: &str = "identity.json";
const KEY_FILE: &str = "kw.key";

fn make(out: &Path, suite: &str) -> Result<()> {
    let suite = parse_suite(suite)?;
    if out.symlink_metadata().is_ok() {
        bail!("{} already exists", out.display());
    }
    let now = clock()?.1.div_euclid(1000);
    let change = kw_kernel::new_identity(
        kw_contract::BindingRole::Device,
        suite,
        None,
        now,
        &Policy::builtin(),
    )
    .kw()?;
    let records: Vec<_> = change
        .chain
        .records()
        .into_iter()
        .map(|checked| checked.record().clone())
        .collect();
    let id = change.chain.identity_id();
    let file = IdentityRecordsFile::encode(id, &records).kw()?;
    files::private_dir(out).kw()?;
    files::write_new(&out.join(KEY_FILE), &change.signing.to_secret_bytes()).kw()?;
    files::write_new(&out.join(IDENTITY_FILE), &file).kw()?;
    say!("TEST-ONLY identity written to {}", out.display());
    say!("identity_id: {id}");
    say!("records: {}", out.join(IDENTITY_FILE).display());
    Ok(())
}

/// A test identity with its key, which must be the one in force.
fn load(dir: &Path) -> Result<(IdentityChain, SecretKey)> {
    let bytes = read(&dir.join(IDENTITY_FILE), MAX_CARRIER_BYTES)?;
    let file = IdentityRecordsFile::parse(&bytes).kw()?;
    let mut chain = IdentityChain::new(file.identity_id);
    chain
        .import(&file.records, &Policy::builtin(), &no_other_identities)
        .kw()?;
    let signer = chain.current_signer().kw()?;
    // Longer than any secret key.
    let secret = files::read_private(&dir.join(KEY_FILE), 256).kw()?;
    let key = SecretKey::from_secret_bytes(signer.suite().kw()?, &secret)
        .map_err(|e| anyhow!("[{}] {e}", e.code()))?;
    if key.public_key().key_id() != signer.key_id {
        bail!("{}: the key is not the one in force", dir.display());
    }
    Ok((chain, key))
}

pub fn run(cmd: &DevCmd) -> Result<()> {
    match cmd {
        DevCmd::Identity { out, suite } => make(out, suite),
        DevCmd::IssueCapability {
            issuer,
            policy_digest,
            out,
            ticket_ref,
            max_quantity,
            max_offline_uses,
            min_witnesses,
            resource_class,
            unit,
            not_before,
            expires_at,
        } => {
            let (chain, key) = load(issuer)?;
            let signer = chain.current_signer().kw()?;
            let now = OffsetDateTime::from_unix_timestamp(clock()?.1.div_euclid(1000))?;
            let not_before = match not_before {
                Some(value) => parse_ts(value)?,
                None => Timestamp::from_datetime_utc(now - time::Duration::hours(1)),
            };
            let expires_at = match expires_at {
                Some(value) => parse_ts(value)?,
                None => Timestamp::from_datetime_utc(now + time::Duration::days(7)),
            };
            let mut envelope = CapabilityEnvelope {
                protocol: CAPABILITY_PROTOCOL.to_owned(),
                version: PROTOCOL_VERSION.to_owned(),
                envelope_id: new_uuid_v4().kw()?,
                source: CapabilitySource {
                    system: SourceSystem::Test,
                    contract_version: "aw001-test".to_owned(),
                    record_digest: Digest::of_bytes(ticket_ref.as_bytes()),
                    assurance: SourceAssurance::NotEstablished,
                },
                authority: CapabilityAuthority {
                    issuer_id: signer.identity_id.clone(),
                    policy_digest: parse_digest(policy_digest)?,
                    authorization_digest: Digest::of_bytes(
                        format!("{}:{ticket_ref}", signer.identity_id).as_bytes(),
                    ),
                },
                capability: CapabilityGrant {
                    ticket_ref: ticket_ref.clone(),
                    action: Action::ReleaseResource,
                    resource_class: parse_resource_class(resource_class).kw()?,
                    unit: parse_unit(unit).kw()?,
                    maximum_quantity: *max_quantity,
                },
                constraints: CapabilityConstraints {
                    not_before,
                    expires_at,
                    maximum_offline_uses: *max_offline_uses,
                    minimum_witnesses: (*min_witnesses > 0).then_some(*min_witnesses),
                    allow_pending_review: Some(true),
                    time_policy: Some(TimePolicy::Strict),
                },
                signature: SignatureBlock::unsigned(signer),
            };
            sign_capability(&mut envelope, &key, &Policy::builtin()).kw()?;
            write_json(out, &envelope)?;
            say!("TEST-ONLY capability written to {}", out.display());
            say!("digest: {}", envelope.content_digest().kw()?);
            say!("issuer: {}", envelope.authority.issuer_id);
            Ok(())
        }
        DevCmd::WitnessSign {
            proposal,
            witness,
            out,
        } => {
            check_outputs(&[proposal], &[out])?;
            let (chain, key) = load(witness)?;
            let value: Value = serde_json::from_slice(&read(proposal, MAX_ARTIFACT_BYTES)?)?;
            let draft = value.get("receipt_draft").unwrap_or(&value);
            let draft = ReceiptDraft::parse(&serde_json::to_vec(draft)?).kw()?;
            let id = chain.identity_id();
            let block = SignatureBlock {
                value: draft.sign_witness(id, &key, &Policy::builtin()).kw()?,
                signer: chain.current_signer().kw()?,
            };
            write_json(out, &block)?;
            say!(
                "TEST-ONLY witness signature of {id} written to {}",
                out.display()
            );
            Ok(())
        }
    }
}
