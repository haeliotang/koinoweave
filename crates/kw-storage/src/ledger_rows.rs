// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every table that follows from the event ledger, column by column. Replay fills an empty
//! database from the events and compares the two, so a new column is covered without more code.

use crate::{META_WAL_TRUNCATION, StorageError, keystore};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use std::collections::BTreeMap;

/// Not here: `events` is the ledger itself, `secrets` cannot be rebuilt (see
/// [`crate::list_secret_labels`]), and the `weave_*` tables belong to the weave crates, which do
/// not record them in the ledger.
pub(crate) const LEDGER_TABLES: [&str; 20] = [
    "meta",
    "identities",
    "identity_records",
    "identity_keys",
    "trust_issuers",
    "peers",
    "peer_roles",
    "crypto_policy_tightening",
    "ledger_checkpoints",
    "interop_bindings",
    "capabilities",
    "stock",
    "reservations",
    "proposals",
    "receipts",
    "refused_receipts",
    "conflicts",
    "reconciliation_runs",
    "outbox",
    "time_anchors",
];

/// Column values as text, by table and primary key.
pub type LedgerRows = BTreeMap<String, BTreeMap<String, String>>;

/// Read those tables, without the `meta` keys that only this crate uses.
pub fn ledger_rows(conn: &Connection) -> Result<LedgerRows, StorageError> {
    let mut rows = LedgerRows::new();
    for table in LEDGER_TABLES {
        let mut info = conn.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0")?;
        let key: Vec<String> = info
            .query_map([table], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        let mut statement = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let names: Vec<String> = statement.column_names().map(str::to_owned).collect();
        let mut found = statement.query([])?;
        while let Some(row) = found.next()? {
            let mut columns = BTreeMap::new();
            for (index, name) in names.iter().enumerate() {
                columns.insert(name.clone(), text(row.get_ref(index)?));
            }
            let key: Vec<&str> = key.iter().map(|name| columns[name].as_str()).collect();
            if table == "meta" && is_own_meta(key[0]) {
                continue;
            }
            rows.insert(format!("{table} {}", key.join(" ")), columns);
        }
    }
    Ok(rows)
}

fn is_own_meta(key: &str) -> bool {
    [keystore::META_KEK_ID, META_WAL_TRUNCATION]
        .iter()
        .any(|own| key == format!("{own:?}"))
}

/// Different for values of different types, such as `1` and `'1'`.
fn text(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(value) => value.to_string(),
        ValueRef::Real(value) => format!("{value:?}"),
        ValueRef::Text(value) => format!("{:?}", String::from_utf8_lossy(value)),
        ValueRef::Blob(value) => format!("x'{}'", hex::encode(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_is_compared_or_left_out_on_purpose() {
        let left_out =
            |table: &&str| ["events", "secrets"].contains(table) || table.starts_with("weave_");
        let mut compared: Vec<&str> = LEDGER_TABLES.to_vec();
        compared.sort_unstable();
        let mut expected: Vec<&str> = crate::schema::TABLES
            .into_iter()
            .filter(|table| !left_out(table))
            .collect();
        expected.sort_unstable();
        assert_eq!(compared, expected);
    }

    #[test]
    fn rows_are_found_by_key_and_types_differ() {
        let storage = crate::Storage::open_in_memory().unwrap();
        let conn = storage.connection();
        crate::meta_set(conn, "device_name", "one").unwrap();
        crate::meta_set(conn, keystore::META_KEK_ID, "x").unwrap();
        crate::request_wal_truncation(conn).unwrap();
        let rows = ledger_rows(conn).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows["meta \"device_name\""]["value"], "\"one\"");
        assert_ne!(
            text(ValueRef::Integer(1)),
            text(ValueRef::Text(b"1".as_slice()))
        );
    }
}
