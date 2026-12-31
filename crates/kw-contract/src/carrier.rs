// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `kw-identity-records/1`: an unsigned carrier of the public records of one identity.
//! See `docs/protocols/receipt-bundle-0.2.md`.

use crate::canonical::canonicalize_bytes;
use crate::error::{ContractError, ErrorCode};
use crate::identity::IdentityRecord;
use crate::keys::IdentityId;
use crate::strict;
use crate::util::{MAX_CARRIER_BYTES, to_json_value, typed};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const IDENTITY_RECORDS_FORMAT: &str = "kw-identity-records/1";
/// Greatest number of items in one array of a carrier.
pub const MAX_CARRIER_ITEMS: usize = 4096;

/// The records are not validated yet: give them to `IdentityChain::import`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecordsFile {
    pub format: String,
    pub identity_id: IdentityId,
    pub records: Vec<Value>,
}

impl IdentityRecordsFile {
    /// The file as KW-CJ, records in (`seq`, `record_digest`) order. `KW-5007` if it would break
    /// the format, `KW-1001` if it would exceed 1 MiB.
    pub fn encode(
        identity_id: &IdentityId,
        records: &[IdentityRecord],
    ) -> Result<Vec<u8>, ContractError> {
        let file = Self {
            format: IDENTITY_RECORDS_FORMAT.to_owned(),
            identity_id: identity_id.clone(),
            records: sorted_records(records)?,
        };
        let bytes = canonicalize_bytes(&to_json_value(&file)?)?;
        Self::parse(&bytes)?;
        Ok(bytes)
    }

    /// Size and strict JSON: `KW-1001`. Everything else about the carrier: `KW-5007`.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_CARRIER_BYTES)?;
        let malformed = |detail: &str| ContractError::new(ErrorCode::BundleMalformed, detail);
        let file: Self = typed(&document).map_err(|e| malformed(e.detail()))?;
        if file.format != IDENTITY_RECORDS_FORMAT {
            return Err(malformed("unknown format"));
        }
        if !(1..=MAX_CARRIER_ITEMS).contains(&file.records.len())
            || !file.records.iter().all(Value::is_object)
        {
            return Err(malformed("records must be 1 to 4096 objects"));
        }
        Ok(file)
    }
}

/// Records as JSON, by (`identity_id`, `seq`, `record_digest`), the order every writer uses.
pub(crate) fn sorted_records(records: &[IdentityRecord]) -> Result<Vec<Value>, ContractError> {
    let mut keyed = Vec::with_capacity(records.len());
    for record in records {
        let key = (&record.identity_id, record.seq, record.digest()?);
        keyed.push((key, to_json_value(record)?));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(keyed.into_iter().map(|(_, value)| value).collect())
}
