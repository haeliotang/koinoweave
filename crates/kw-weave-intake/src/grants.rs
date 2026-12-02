// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave grants`: the received grants, deduplicated by (origin, id, digest).
//!
//! Revocations (also kind `weave.grant`) are not listed as grants; they appear as the reason a
//! grant is revoked. Whether a grant can be derived is answered by running the derivation
//! checks without signing ([`crate::derive::check`]) against its grantee key.

use crate::derive;
use crate::error::Result;
use crate::store::Layout;
use kw_kernel::Device;
use serde::Serialize;
use serde_json::Value;

/// A revocation found in an accepted import (index facts; derivation re-verifies it).
#[derive(Clone, Debug, Serialize)]
pub struct Revocation {
    pub digest: String,
    pub id: String,
    pub effective_at: Option<String>,
}

/// One received grant.
#[derive(Clone, Debug, Serialize)]
pub struct GrantView {
    pub origin_project: String,
    pub origin_instance: String,
    pub id: String,
    pub digest: String,
    pub granter_key: Option<String>,
    pub granter_type: Option<String>,
    pub single_human_signature: bool,
    pub grantee: Option<String>,
    pub kinds: Vec<String>,
    pub actions: Vec<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub expired: bool,
    pub revoked_by: Vec<Revocation>,
    pub same_id_different_bytes: bool,
    pub derived_as: Option<String>,
    pub derivable: bool,
    /// `[KWW-xxxx] reason` when not derivable.
    pub refusal: Option<String>,
}

fn strings(value: &Value, pointer: &str) -> Vec<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// List the received grants.
pub fn list(device: &Device, now: i64) -> Result<Vec<GrantView>> {
    let conn = device.storage().connection();
    let layout = Layout::new(device.data_dir());
    let mut statement = conn.prepare(
        "SELECT DISTINCT r.origin_project, r.origin_instance, r.record_id, r.digest \
         FROM weave_import_records r JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.kind = 'weave.grant' AND r.grant_action = 'grant' \
         ORDER BY r.origin_project, r.origin_instance, r.record_id, r.digest",
    )?;
    let keys = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut views = Vec::new();
    for (origin_project, origin_instance, id, digest) in keys {
        let digests: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT r.digest) FROM weave_import_records r \
             JOIN weave_imports i ON i.import_id = r.import_id \
             WHERE i.state = 'accepted' AND r.origin_project = ?1 AND r.origin_instance = ?2 AND r.record_id = ?3",
            rusqlite::params![origin_project, origin_instance, id],
            |row| row.get(0),
        )?;
        let mut revocations = conn.prepare(
            "SELECT DISTINCT r.digest, r.record_id, r.effective_at FROM weave_import_records r \
             JOIN weave_imports i ON i.import_id = r.import_id \
             WHERE i.state = 'accepted' AND r.grant_action = 'revoke' AND r.revokes_origin_project = ?1 \
               AND r.revokes_origin_instance = ?2 AND r.revokes_id = ?3 AND r.revokes_digest = ?4 \
             ORDER BY r.digest",
        )?;
        let revoked_by = revocations
            .query_map(
                rusqlite::params![origin_project, origin_instance, id, digest],
                |row| {
                    Ok(Revocation {
                        digest: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        id: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        effective_at: row.get(2)?,
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let derived_as: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
            "SELECT envelope_id FROM weave_grant_derivations WHERE grant_digest = ?1",
            [&digest],
            |row| row.get(0),
        ))?;
        let mut view = GrantView {
            origin_project,
            origin_instance,
            id,
            digest: digest.clone(),
            granter_key: None,
            granter_type: None,
            single_human_signature: false,
            grantee: None,
            kinds: Vec::new(),
            actions: Vec::new(),
            valid_from: None,
            valid_until: None,
            expired: false,
            revoked_by,
            same_id_different_bytes: digests > 1,
            derived_as,
            derivable: false,
            refusal: None,
        };
        match derive::load_grant(conn, &layout, &digest) {
            Ok((grant, report)) => {
                let value = &grant.value;
                let text = |p: &str| value.pointer(p).and_then(Value::as_str).map(str::to_owned);
                view.granter_key = text("/actor/key");
                view.granter_type = text("/actor/type");
                view.single_human_signature = derive::check_human_root(&grant, &report).is_ok();
                view.grantee = text("/body/grant/grantee/key");
                view.kinds = strings(value, "/body/grant/kinds");
                view.actions = strings(value, "/body/grant/actions");
                view.valid_from = text("/body/grant/valid_from");
                view.valid_until = text("/body/grant/valid_until");
                view.expired = view
                    .valid_until
                    .as_deref()
                    .and_then(|t| kw_contract::Timestamp::parse(t).ok())
                    .is_some_and(|t| i128::from(now) * 1_000_000_000 > t.unix_nanos());
            }
            Err(error) => {
                view.refusal = Some(error.to_string());
                views.push(view);
                continue;
            }
        }
        let grantee = view.grantee.clone().unwrap_or_default();
        match derive::check(device, &digest, &grantee, now) {
            Ok(_) => view.derivable = true,
            Err(error) => view.refusal = Some(error.to_string()),
        }
        views.push(view);
    }
    Ok(views)
}
