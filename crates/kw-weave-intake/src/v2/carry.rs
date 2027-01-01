// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2 export --carry-received`: for each capability that was derived from a received
//! grant, the grant itself, the identity logs of its granter and grantee as far as they were
//! received, and every received revocation of it. Exact stored bytes, public records only. The
//! evidence is personal and stays here.

use crate::error::{IntakeError, Result, codes};
use crate::v2::derive::check_not_erased;
use crate::v2::import::{self, Originals, StoredRecord};
use crate::v2::text;
use kw_bridge_weave::export::CarriedRecord;
use kw_bridge_weave::v2::record::KIND_IDENTITY;
use kw_kernel::Device;
use std::collections::BTreeMap;

fn refused(message: String) -> IntakeError {
    IntakeError::new(codes::EXPORT_CARRY_REFUSED, message)
}

pub fn carried(device: &Device) -> Result<Vec<CarriedRecord>> {
    let _lock = import::lock(device.data_dir())?;
    let conn = device.storage().connection();
    let derivations = conn
        .prepare(
            "SELECT grant_digest, capability_digest FROM weave_grant_derivations \
             WHERE grant_digest LIKE 'sha384:%' ORDER BY grant_digest",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<(String, String)>, _>>()?;
    let originals = Originals::load(conn, device.data_dir())?;
    let mut carried: BTreeMap<String, CarriedRecord> = BTreeMap::new();
    for (grant_digest, capability_digest) in derivations {
        let grant = originals
            .records()
            .find(|record| record.digest == grant_digest)
            .ok_or_else(|| {
                refused(format!(
                    "{grant_digest}: no accepted original has the derived grant"
                ))
            })?;
        check_not_erased(&originals, grant).map_err(|e| refused(e.message))?;
        let parties = [
            text(&grant.value, "/actor/identity"),
            text(&grant.value, "/body/grant/grantee/identity"),
        ];
        let belongs = |record: &&StoredRecord| {
            let value = &record.value;
            record.digest == grant_digest
                || text(value, "/body/revoke/grant/digest") == Some(&grant_digest)
                || (text(value, "/kind") == Some(KIND_IDENTITY)
                    && parties.contains(&text(value, "/actor/identity")))
        };
        for record in originals.records().filter(belongs) {
            // An identity event has no labels; a missing label on anything else is not `public`.
            let public = text(&record.value, "/labels/sensitivity") == Some("public")
                || text(&record.value, "/kind") == Some(KIND_IDENTITY);
            if !public {
                return Err(refused(format!(
                    "{}: not labelled `public`; only public records are carried",
                    record.digest
                )));
            }
            let entry = carried
                .entry(record.digest.clone())
                .or_insert_with(|| CarriedRecord {
                    digest: record.digest.clone(),
                    bytes: record.bytes.clone(),
                    capability_digests: Vec::new(),
                });
            entry.capability_digests.push(capability_digest.clone());
        }
    }
    Ok(carried.into_values().collect())
}
