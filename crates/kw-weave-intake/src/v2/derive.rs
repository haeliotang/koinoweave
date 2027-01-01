// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2 grants` and `kw weave2 grant derive`: one KW-001 capability from one root grant that
//! a person signed.
//!
//! Whether the grant authorises this issuer is the verifier's decision, not a rule written here:
//! the issuer signs a record of the kind `koinoweave.capability` under the grant, and the verifier
//! judges it with everything accepted so far, now, at the end of the capability and whenever a
//! known revocation takes effect in between. So revocations, expiry, cutoffs, pins, the grantee and
//! its log are all judged by section 7.3 of the format. The record is thrown away; the capability is what gets used.
//!
//! What the format leaves to the application is checked here: who may grant, what `scope` says,
//! that the ticket is used once, that nothing it rests on was erased.

use crate::derive::{self as shared, Basis, Derived, admission, strings};
use crate::error::{IntakeError, Result, codes};
use crate::issuer::{self, IssuerDir};
use crate::v2::identity::{IdentityDir, Use};
use crate::v2::import::{self, Original, Originals, StoredRecord};
use crate::v2::judge::{self, Policy};
use crate::v2::text;
use kw_bridge_weave::v2::FORMAT;
use kw_bridge_weave::v2::record::{Record, Signer, signed};
use kw_contract::{
    CapabilityGrant, CapabilitySource, Digest, SourceAssurance, SourceSystem, Timestamp,
};
use kw_kernel::Device;
use rusqlite::{Connection, OptionalExtension as _};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const KIND_GRANT: &str = "weave.grant";
/// Names the maker of the record that the verifier judges. The format wants a model of every agent.
const MODEL: &str = "koinoweave/capability-issuer@2";
/// KW-001 has room for a SHA-256 digest only, so a capability names the grant by the digest of its
/// SHA-384 digest string, in a domain of its own.
const SOURCE_DIGEST_DOMAIN: &str = "koinoweave/2/weave-record-2-digest\n";

fn refuse(code: &'static str, message: impl Into<String>) -> IntakeError {
    IntakeError::new(code, message)
}

/// `source.record_digest` of a capability from the record with this digest.
pub fn source_digest(record_digest: &str) -> String {
    crate::sha256_prefixed(format!("{SOURCE_DIGEST_DOMAIN}{record_digest}").as_bytes())
}

/// The grants among the records, each digest once.
fn grants(originals: &Originals) -> impl Iterator<Item = (&Original, &StoredRecord)> {
    let mut seen = BTreeSet::new();
    originals
        .all
        .iter()
        .flat_map(|original| {
            original
                .registered
                .iter()
                .map(move |record| (original, record))
        })
        .filter(|(_, record)| is_grant(record))
        .filter(move |(_, record)| seen.insert(record.digest.clone()))
}

fn is_grant(record: &StoredRecord) -> bool {
    text(&record.value, "/kind") == Some(KIND_GRANT)
        && text(&record.value, "/body/action") == Some("grant")
}

fn origin_and_id(value: &Value) -> [Option<&str>; 3] {
    ["/origin/project", "/origin/instance", "/id"].map(|pointer| text(value, pointer))
}

/// Another record under the name of this one, in anything accepted.
fn check_one_record_per_id(originals: &Originals, grant: &StoredRecord) -> Result<()> {
    let name = origin_and_id(&grant.value);
    let is_placeholder = |value: &Value| text(value, "/kind") == Some("weave.erased");
    let other = originals.records().find(|other| {
        other.digest != grant.digest
            && !is_placeholder(&other.value)
            && origin_and_id(&other.value) == name
    });
    match other {
        None => Ok(()),
        Some(other) => Err(refuse(
            codes::DERIVE_ID_BYTES_DIFFER,
            format!(
                "{} and {} are two records with one origin and id; neither is derived from",
                grant.digest, other.digest
            ),
        )),
    }
}

/// Attested erasure of the grant or of its evidence, by a placeholder or by an erasure record, in
/// anything accepted. As in ADR 0008, whoever attests it. An erased revocation needs no rule: the
/// copy that was accepted once still counts.
pub(crate) fn check_not_erased(originals: &Originals, grant: &StoredRecord) -> Result<()> {
    let mut targets = vec![grant.digest.as_str()];
    targets.extend(text(&grant.value, "/body/grant/evidence/digest"));
    for record in originals.known() {
        let erased = match text(&record.value, "/kind") {
            Some("weave.erased") => text(&record.value, "/digest"),
            Some("weave.erasure") => text(&record.value, "/body/erased/digest"),
            _ => None,
        };
        if let Some(erased) = erased.filter(|digest| targets.contains(digest)) {
            return Err(refuse(
                codes::DERIVE_ERASURE_ATTESTED,
                format!(
                    "{}: the erasure of {erased} is attested in an accepted import; an erased \
                     grant or evidence is never derived from",
                    grant.digest
                ),
            ));
        }
    }
    Ok(())
}

/// A root grant that one person alone signed.
fn check_human_root(grant: &StoredRecord) -> Result<()> {
    let value = &grant.value;
    let signers = value["signers"].as_array().map_or(0, Vec::len);
    // With one signer the format makes it the actor (section 4.3).
    if text(value, "/actor/type") == Some("human") && signers == 1 {
        return Ok(());
    }
    Err(refuse(
        codes::DERIVE_NOT_HUMAN_ROOT,
        format!(
            "{}: only a root grant signed by exactly one person can be derived",
            grant.digest
        ),
    ))
}

/// The grant and the evidence that it names are valid records of one accepted container, judged
/// now.
fn check_container(
    originals: &Originals,
    grant: &StoredRecord,
    policy: &Policy,
    context: &[Vec<u8>],
    now_millis: i64,
) -> Result<()> {
    let evidence = &grant.value["body"]["grant"]["evidence"];
    let kind = kw_bridge_aw::WEAVE_GRANT_EVIDENCE_KIND;
    if text(evidence, "/kind") != Some(kind) {
        return Err(refuse(
            codes::DERIVE_EVIDENCE,
            format!("the grant must name evidence of the kind `{kind}`"),
        ));
    }
    let mut last = refuse(codes::DERIVE_GRANT_UNKNOWN, "no container with this grant");
    let holders = originals.all.iter().filter(|original| {
        let mut records = original.registered.iter();
        records.any(|record| record.digest == grant.digest)
    });
    for original in holders {
        let id = &original.row.import_id;
        let verdict =
            import::judge_again(original, context, policy, now_millis).map_err(not_authorised)?;
        if !verdict.accepted {
            last = refuse(
                codes::DERIVE_NOT_VALID_NOW,
                format!("{}: import {id} is {} now", grant.digest, verdict.summary()),
            );
            continue;
        }
        let digest = text(evidence, "/digest").unwrap_or_default();
        let found = verdict.record(digest).is_some_and(|record| {
            record["verdict"] == "valid"
                && ["kind", "id", "origin"]
                    .iter()
                    .all(|name| record[name] == evidence[name])
        });
        if found {
            return Ok(());
        }
        last = refuse(
            codes::DERIVE_EVIDENCE,
            format!("the evidence of the grant is not a valid record of import {id}"),
        );
    }
    Err(last)
}

/// A ticket gives one capability, whatever grant of its origin or of the same person names it, and
/// in whichever version. The origin of a record is a claim; the person is who signed.
fn check_ticket(
    conn: &Connection,
    originals: &Originals,
    grant: &StoredRecord,
    ticket_ref: &str,
) -> Result<()> {
    let [project, instance, _] = origin_and_id(&grant.value);
    let wanted = format!("koinoweave.ticket_ref={ticket_ref}");
    let person = text(&grant.value, "/actor/identity");
    let received = grants(originals).any(|(_, other)| {
        let [other_project, other_instance, _] = origin_and_id(&other.value);
        let same_origin = (other_project, other_instance) == (project, instance);
        (same_origin || text(&other.value, "/actor/identity") == person)
            && other.digest != grant.digest
            && strings(&other.value, "/body/grant/scope").contains(&wanted)
    });
    // The same publisher had another name in the retired version.
    let derived: i64 = conn.query_row(
        "SELECT COUNT(*) FROM weave_grant_derivations WHERE grant_origin_project = ?1 \
         AND (grant_origin_instance = ?2 OR grant_origin_instance NOT LIKE 'weave-id:%') \
         AND ticket_ref = ?3",
        rusqlite::params![project, instance, ticket_ref],
        |row| row.get(0),
    )?;
    if received || derived > 0 {
        return Err(refuse(
            codes::DERIVE_TICKET_REUSED,
            format!(
                "ticket_ref `{ticket_ref}` is named by another grant of the same origin or \
                 person; a ticket is derived once"
            ),
        ));
    }
    Ok(())
}

fn time_of(grant: &StoredRecord, pointer: &str) -> Result<Option<Timestamp>> {
    text(&grant.value, pointer)
        .map(Timestamp::parse)
        .transpose()
        .map_err(|e| refuse(codes::DERIVE_WINDOW, format!("{pointer}: {e}")))
}

/// From the time the grant claims to be recorded at until before its end. The format lets a grant
/// authorise before `valid_until`; the kernel lets a capability be used up to and including the
/// second `expires_at`. So that second has to end before the grant does.
fn window(grant: &StoredRecord, now_millis: i64) -> Result<(Timestamp, Timestamp)> {
    let from = time_of(grant, "/recorded_at")?
        .ok_or_else(|| refuse(codes::DERIVE_WINDOW, "the grant has no recorded_at"))?;
    if from.unix_nanos() > shared::millis_to_nanos(now_millis) {
        return Err(refuse(
            codes::DERIVE_WINDOW,
            format!("the grant says it was recorded at {from}, which is in the future"),
        ));
    }
    let until = time_of(grant, "/body/grant/valid_until")?.ok_or_else(|| {
        refuse(
            codes::DERIVE_WINDOW,
            "the grant has no valid_until; an open-ended grant is not derived",
        )
    })?;
    Ok((from, shared::unix_ts(until.unix_seconds() - 1)?))
}

/// The record by which the issuer shows that the grant authorises it.
fn claim(
    grant: &StoredRecord,
    identity: &IdentityDir,
    envelope_id: &str,
    now_millis: i64,
) -> Result<Vec<u8>> {
    let log = identity.log();
    let [project, instance, id] = origin_and_id(&grant.value);
    let record = Record {
        kind: kw_bridge_weave::KIND_CAPABILITY,
        instance: log.identity(),
        id: envelope_id,
        stage: "proposed",
        actor: json!({
            "type": log.class(),
            "identity": log.identity(),
            "model": MODEL,
            "idempotency_key": envelope_id,
            "on_behalf_of": grant.value["actor"]["identity"],
            "grant": {
                "digest": grant.digest,
                "id": id,
                "kind": KIND_GRANT,
                "origin": {"instance": instance, "project": project},
            },
        }),
        recorded_at: &judge::ts(now_millis)?,
        body: json!({"envelope_id": envelope_id}),
    };
    let signer = Signer {
        key: identity.key(Use::Issuer)?,
        identity: log.identity(),
        event: Some(log.head()),
    };
    let value = signed(record, &[signer])?;
    Ok(kw_bridge_weave::wr::canonical(&value)?.into_bytes())
}

/// The policy was read before, so it is good; what the verifier refuses is to judge at all at this
/// instant. It does so after the `digest_cutoff` of the policy.
fn not_authorised(error: IntakeError) -> IntakeError {
    match error.code {
        codes::POLICY_REFUSED => refuse(
            codes::DERIVE_NOT_AUTHORISED,
            format!("the policy allows no verdict: {}", error.message),
        ),
        _ => error,
    }
}

/// When to ask the verifier: now, at the last instant at which the kernel allows a use, and when
/// a revocation takes effect in between. The last is no matter of course: a revocation loses its
/// effect again once its signer's key is cut off as compromised.
fn instants(
    originals: &Originals,
    grant: &StoredRecord,
    now_millis: i64,
    expires_at: &Timestamp,
) -> Result<BTreeSet<i64>> {
    let end = expires_at.unix_seconds().saturating_mul(1000) + 999;
    let mut instants = BTreeSet::from([now_millis, end.max(now_millis)]);
    for record in originals.known() {
        if text(&record.value, "/body/revoke/grant/digest") != Some(&grant.digest) {
            continue;
        }
        if let Some(at) = time_of(record, "/body/revoke/at")? {
            let at = at.unix_nanos().div_euclid(1_000_000);
            let at = i64::try_from(at).map_err(IntakeError::storage)?;
            if (now_millis..end).contains(&at) {
                instants.insert(at);
            }
        }
    }
    Ok(instants)
}

/// The verifier's word on `claim` at `at_millis`.
fn check_authorised(
    claim: &[u8],
    grant: &str,
    policy: &Policy,
    context: &[Vec<u8>],
    at_millis: i64,
) -> Result<()> {
    let verdict = policy
        .at(at_millis, context)
        .map_err(not_authorised)?
        .record(claim)?;
    if verdict.accepted {
        return Ok(());
    }
    let code = match text(&verdict.report, "/records/0/error") {
        Some("E_GRANT_REVOKED") => codes::DERIVE_REVOKED,
        Some("E_GRANT_EXPIRED") => codes::DERIVE_WINDOW,
        Some("E_GRANT_GRANTEE") => codes::DERIVE_GRANTEE,
        Some("E_GRANT_SCOPE") => codes::DERIVE_KINDS_ACTIONS,
        _ => codes::DERIVE_NOT_AUTHORISED,
    };
    Err(refuse(
        code,
        format!(
            "{grant}: at {} the verifier says that a capability under this grant is {}",
            judge::ts(at_millis)?,
            verdict.summary()
        ),
    ))
}

/// Who derives, and by which trust.
pub struct By<'a> {
    /// The identity that signs the capability (KW-004).
    pub issuer: &'a IssuerDir,
    /// The identity that grants name (`weave-record/2`).
    pub identity: &'a IdentityDir,
    pub policy: &'a Policy,
}

/// `kw weave2 grant derive`. Repeated after a crash it signs no second capability, as in the
/// retired version.
pub fn derive(
    device: &mut Device,
    grant_digest: &str,
    by: &By<'_>,
    out: &Path,
    now_millis: i64,
) -> Result<Derived> {
    let _lock = import::lock(device.data_dir())?;
    let basis = check(device, grant_digest, by, now_millis)?;
    shared::sign_and_admit(device, &basis, by.issuer, out, now_millis)
}

fn check(device: &Device, grant_digest: &str, by: &By<'_>, now_millis: i64) -> Result<Basis> {
    let conn = device.storage().connection();
    let originals = Originals::load(conn, device.data_dir())?;
    let (_, grant) = grants(&originals)
        .find(|(_, record)| record.digest == grant_digest)
        .ok_or_else(|| {
            refuse(
                codes::DERIVE_GRANT_UNKNOWN,
                format!("{grant_digest}: no accepted import holds a grant with this digest"),
            )
        })?;
    shared::check_not_derived(conn, grant_digest)?;
    check_one_record_per_id(&originals, grant)?;
    check_not_erased(&originals, grant)?;
    check_human_root(grant)?;
    // Once as if the refused containers had never come, so that they give nothing, and once with
    // what they take away.
    let mut contexts = vec![originals.context()];
    if !originals.kept.is_empty() {
        contexts.push(originals.full_context());
    }
    for context in &contexts {
        check_container(&originals, grant, by.policy, context, now_millis)?;
    }

    let issuer_id = by.issuer.identity_id();
    let trust = shared::issuer_trust(device, issuer_id)?;
    let (from, until) = window(grant, now_millis)?;
    let now = now_millis.div_euclid(1000);
    let (not_before, expires_at) = shared::issuer_window(from, until, &trust, now)?;
    if expires_at.unix_seconds() < now {
        return Err(refuse(
            codes::DERIVE_WINDOW,
            format!("the grant or the issuer registration ends at {expires_at}, which is past"),
        ));
    }

    let envelope_id = shared::envelope_id(grant_digest, issuer_id);
    let claim = claim(grant, by.identity, &envelope_id, now_millis)?;
    let instants = instants(&originals, grant, now_millis, &expires_at)?;
    for mut context in contexts {
        context.extend(by.identity.log().files().iter().cloned());
        context.sort();
        context.dedup();
        for at in &instants {
            check_authorised(&claim, grant_digest, by.policy, &context, *at)?;
        }
    }

    let scope = shared::parse_scope(&strings(&grant.value, "/body/grant/scope"))
        .map_err(|why| refuse(codes::DERIVE_SCOPE, why))?;
    let scope_error = |e: kw_kernel::KernelError| refuse(codes::DERIVE_SCOPE, e.detail());
    let action = kw_bridge_aw::weave_grant_capability_action(shared::AXIOWEAVE_ACTION)
        .map_err(|e| refuse(codes::DERIVE_MAPPING, e.to_string()))
        .and_then(|action| {
            kw_kernel::parse_action(action).map_err(|e| refuse(codes::DERIVE_MAPPING, e.detail()))
        })?;
    check_ticket(conn, &originals, grant, &scope.ticket_ref)?;
    shared::check_not_ended(conn, grant_digest, issuer_id)?;

    let (_, policy_digest) = issuer::policy();
    let [project, instance, id] = origin_and_id(&grant.value).map(|t| t.unwrap_or("").to_owned());
    Ok(Basis {
        grant_digest: grant_digest.to_owned(),
        origin_project: project,
        origin_instance: instance,
        grant_id: id,
        grantee: by.identity.log().identity().to_owned(),
        source: CapabilitySource {
            system: SourceSystem::Axioweave,
            contract_version: FORMAT.to_owned(),
            record_digest: Digest::parse_prefixed(&source_digest(grant_digest))
                .map_err(|_| admission("source digest"))?,
            // Both suites of the format are, and the verifier accepts no other.
            assurance: SourceAssurance::PostQuantum,
        },
        policy_digest,
        capability: CapabilityGrant {
            resource_class: kw_kernel::parse_resource_class(&scope.resource_class)
                .map_err(scope_error)?,
            unit: kw_kernel::parse_unit(&scope.unit).map_err(scope_error)?,
            ticket_ref: scope.ticket_ref,
            action,
            maximum_quantity: scope.maximum_quantity,
        },
        not_before,
        expires_at,
    })
}

/// One received grant, as `kw weave2 grants` lists it.
#[derive(Clone, Debug, Serialize)]
pub struct GrantView {
    pub digest: String,
    pub origin_project: String,
    pub origin_instance: String,
    pub id: String,
    pub granter: String,
    pub granter_type: String,
    pub grantee: String,
    pub kinds: Vec<String>,
    pub actions: Vec<String>,
    pub scope: Vec<String>,
    pub valid_until: Option<String>,
    /// The verifier on the grant itself, now. Whether it can be derived shows the derivation.
    pub verdict: String,
    /// Digests of received records that name this grant as revoked, whether they count or not.
    pub revoked_by: Vec<String>,
    pub derived_as: Option<String>,
    pub import_id: String,
}

/// `kw weave2 grants --policy P`.
pub fn list(device: &Device, policy: &Policy, now_millis: i64) -> Result<Vec<GrantView>> {
    let _lock = import::lock(device.data_dir())?;
    let conn = device.storage().connection();
    let originals = Originals::load(conn, device.data_dir())?;
    let judge = policy.at(now_millis, &originals.full_context())?;
    grants(&originals)
        .map(|(original, grant)| {
            let value = &grant.value;
            let member = |pointer| text(value, pointer).unwrap_or_default().to_owned();
            let revoked_by = originals
                .known()
                .filter(|record| {
                    text(&record.value, "/body/revoke/grant/digest") == Some(&grant.digest)
                })
                .map(|record| record.digest.clone())
                .collect::<BTreeSet<_>>();
            Ok(GrantView {
                digest: grant.digest.clone(),
                origin_project: member("/origin/project"),
                origin_instance: member("/origin/instance"),
                id: member("/id"),
                granter: member("/actor/identity"),
                granter_type: member("/actor/type"),
                grantee: member("/body/grant/grantee/identity"),
                kinds: strings(value, "/body/grant/kinds"),
                actions: strings(value, "/body/grant/actions"),
                scope: strings(value, "/body/grant/scope"),
                valid_until: text(value, "/body/grant/valid_until").map(str::to_owned),
                verdict: judge.record(&grant.bytes)?.summary(),
                revoked_by: revoked_by.into_iter().collect(),
                derived_as: conn
                    .query_row(
                        "SELECT envelope_id FROM weave_grant_derivations WHERE grant_digest = ?1",
                        [&grant.digest],
                        |row| row.get(0),
                    )
                    .optional()?,
                import_id: original.row.import_id.clone(),
            })
        })
        .collect()
}
