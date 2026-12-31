// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Schema version 6, complete. A change needs a new version; there are no migrations.

use crate::{SCHEMA_VERSION, StorageError};
use rusqlite::Connection;

/// Every table. A test compares the list with a new database.
pub(crate) const TABLES: [&str; 34] = [
    "meta",
    "events",
    "secrets",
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
    "weave_record_salts",
    "weave_export_chain",
    "weave_export_chain_history",
    "weave_record_opaque_ids",
    "weave_imports",
    "weave_import_records",
    "weave_pending_keys",
    "weave_chain_heads",
    "weave_intake_journal",
    "weave_intake_audit",
    "weave_issuer_keys",
    "weave_grant_derivations",
];

/// Create the schema in a database without one. Call it inside a transaction.
pub(crate) fn create(conn: &Connection) -> Result<(), StorageError> {
    // The first statement of the transaction that creates a device: whoever comes second fails.
    match crate::user_version(conn)? {
        0 => {}
        SCHEMA_VERSION => {
            let path = conn.path().unwrap_or_default().to_owned();
            return Err(StorageError::AlreadyInitialized(path));
        }
        other => return Err(StorageError::unsupported_version(other)),
    }
    conn.execute_batch(SQL)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

const SQL: &str = r#"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE events (
    seq             INTEGER PRIMARY KEY,
    event_id        TEXT UNIQUE NOT NULL,
    prev_hash       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    hash            TEXT NOT NULL
);
CREATE INDEX idx_events_kind ON events(kind);

-- Sealed secret keys. Everything but `sealed` and `suite` is authenticated with the secret.
CREATE TABLE secrets (
    name            TEXT PRIMARY KEY,
    identity_id     TEXT NOT NULL,
    key_epoch       INTEGER NOT NULL,
    key_id          TEXT NOT NULL,
    suite           TEXT NOT NULL,
    purposes        TEXT NOT NULL,
    sealed          BLOB NOT NULL,
    created_at_unix INTEGER NOT NULL
);

-- The device's own identity and every pinned one. `state`, `head_digest` and `current_*` are
-- derived from identity_records; `current_*` are null unless the identity is ACTIVE.
CREATE TABLE identities (
    identity_id       TEXT PRIMARY KEY,
    is_local          INTEGER NOT NULL CHECK (is_local IN (0, 1)),
    state             TEXT NOT NULL CHECK (state IN ('ACTIVE', 'STOPPED', 'CONFLICT', 'REVOKED')),
    head_digest       TEXT,
    current_key_epoch INTEGER,
    current_key_id    TEXT,
    pinned_at_unix    INTEGER NOT NULL
);
CREATE UNIQUE INDEX identities_one_local ON identities (is_local) WHERE is_local = 1;

-- Valid KW-004 records of those identities. Insert only.
CREATE TABLE identity_records (
    record_digest   TEXT PRIMARY KEY,
    identity_id     TEXT NOT NULL REFERENCES identities (identity_id),
    seq             INTEGER NOT NULL,
    record_type     TEXT NOT NULL,
    previous_digest TEXT,
    canonical_json  TEXT NOT NULL,
    stored_at_unix  INTEGER NOT NULL
);
CREATE INDEX identity_records_by_identity ON identity_records (identity_id, seq);

-- The keys a record introduces. Insert only. The component digests find a key half that is
-- used a second time; the import transaction checks them, because the same key on two branches
-- of one identity is allowed.
CREATE TABLE identity_keys (
    identity_id         TEXT NOT NULL REFERENCES identities (identity_id),
    record_digest       TEXT NOT NULL REFERENCES identity_records (record_digest),
    key_epoch           INTEGER NOT NULL,
    key_id              TEXT NOT NULL,
    suite               TEXT NOT NULL,
    public_key          TEXT NOT NULL,
    purposes            TEXT NOT NULL,
    component_1         TEXT NOT NULL,
    component_2         TEXT NOT NULL,
    recovery_key_id     TEXT,
    recovery_public_key TEXT,
    recovery_component  TEXT,
    PRIMARY KEY (identity_id, record_digest)
);
CREATE INDEX identity_keys_by_key_id ON identity_keys (key_id);
CREATE INDEX identity_keys_by_component_1 ON identity_keys (component_1);
CREATE INDEX identity_keys_by_component_2 ON identity_keys (component_2);
CREATE INDEX identity_keys_by_recovery_key_id ON identity_keys (recovery_key_id);
CREATE INDEX identity_keys_by_recovery_component ON identity_keys (recovery_component);

-- Local authorization. One row for each identity for ever; revoking it is final.
CREATE TABLE trust_issuers (
    identity_id             TEXT PRIMARY KEY REFERENCES identities (identity_id),
    label                   TEXT NOT NULL,
    accepted_policy_digests TEXT NOT NULL,
    accepted_assurance      TEXT NOT NULL,
    valid_from_unix         INTEGER,
    valid_until_unix        INTEGER,
    revoked_at_unix         INTEGER,
    revoke_reason           TEXT,
    added_at_unix           INTEGER NOT NULL
);

CREATE TABLE peers (
    identity_id     TEXT PRIMARY KEY REFERENCES identities (identity_id),
    label           TEXT NOT NULL,
    revoked_at_unix INTEGER,
    revoke_reason   TEXT,
    added_at_unix   INTEGER NOT NULL
);

CREATE TABLE peer_roles (
    identity_id     TEXT NOT NULL REFERENCES peers (identity_id),
    role            TEXT NOT NULL CHECK (role IN ('executor', 'witness')),
    revoked_at_unix INTEGER,
    revoke_reason   TEXT,
    added_at_unix   INTEGER NOT NULL,
    PRIMARY KEY (identity_id, role)
);

-- `event_seq` is the ledger event that recorded the row; replay needs the order. Insert only.
CREATE TABLE crypto_policy_tightening (
    event_seq       INTEGER PRIMARY KEY,
    suite           TEXT NOT NULL,
    purpose         TEXT,
    status          TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE ledger_checkpoints (
    event_seq       INTEGER PRIMARY KEY,
    covered_seq     INTEGER NOT NULL,
    head_hash       TEXT NOT NULL,
    key_epoch       INTEGER NOT NULL,
    key_id          TEXT NOT NULL,
    canonical_json  TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL
);

-- Signed once and reused byte for byte, so insert only.
CREATE TABLE interop_bindings (
    identity_id     TEXT NOT NULL REFERENCES identities (identity_id),
    role            TEXT NOT NULL CHECK (role IN ('device', 'issuer')),
    wr_key_id       TEXT NOT NULL,
    key_epoch       INTEGER NOT NULL,
    canonical_json  TEXT NOT NULL,
    stored_at_unix  INTEGER NOT NULL,
    PRIMARY KEY (identity_id, role, wr_key_id, key_epoch)
);
CREATE INDEX interop_bindings_by_wr_key ON interop_bindings (wr_key_id);

-- `status` is the outcome of import and use. `authority_state` is whether the authorization
-- still stands; REVOKED is final. Neither changes the other. `accepted_at_unix` is the first
-- acceptance: a key that retires later does not affect the capability any more.
-- An issuer chooses the `envelope_id`, so it names a capability only together with the issuer.
CREATE TABLE capabilities (
    envelope_id               TEXT NOT NULL,
    content_digest            TEXT UNIQUE NOT NULL,
    issuer_id                 TEXT NOT NULL,
    key_epoch                 INTEGER NOT NULL,
    key_id                    TEXT NOT NULL,
    suite                     TEXT NOT NULL,
    assurance                 TEXT NOT NULL,
    policy_digest             TEXT NOT NULL,
    protocol_version          TEXT NOT NULL,
    action                    TEXT NOT NULL,
    resource_class            TEXT NOT NULL,
    unit                      TEXT NOT NULL,
    maximum_quantity          INTEGER NOT NULL,
    maximum_offline_uses      INTEGER NOT NULL,
    minimum_witnesses         INTEGER NOT NULL,
    allow_pending_review      INTEGER NOT NULL,
    time_policy               TEXT NOT NULL,
    not_before_unix           INTEGER NOT NULL,
    expires_at_unix           INTEGER NOT NULL,
    status                    TEXT NOT NULL,
    authority_state           TEXT NOT NULL
        CHECK (authority_state IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    canonical_json            TEXT NOT NULL,
    imported_at_unix          INTEGER NOT NULL,
    accepted_at_unix          INTEGER,
    local_uses                INTEGER NOT NULL DEFAULT 0,
    local_executed_quantity   INTEGER NOT NULL DEFAULT 0,
    conflict_flag             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (issuer_id, envelope_id)
);

CREATE TABLE stock (
    item_id            TEXT PRIMARY KEY,
    resource_class     TEXT NOT NULL,
    unit               TEXT NOT NULL,
    total              INTEGER NOT NULL,
    reserved           INTEGER NOT NULL,
    delivered          INTEGER NOT NULL,
    registered_at_unix INTEGER NOT NULL
);

CREATE TABLE reservations (
    reservation_id    TEXT PRIMARY KEY,
    item_id           TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    quantity          INTEGER NOT NULL,
    purpose           TEXT NOT NULL,
    status            TEXT NOT NULL,
    created_at_unix   INTEGER NOT NULL
);

CREATE TABLE proposals (
    proposal_id        TEXT PRIMARY KEY,
    capability_digest  TEXT NOT NULL,
    item_id            TEXT NOT NULL,
    quantity           INTEGER NOT NULL,
    reservation_id     TEXT NOT NULL,
    receipt_id         TEXT NOT NULL,
    operation_id       TEXT NOT NULL,
    receipt_draft_json TEXT NOT NULL,
    status             TEXT NOT NULL,
    created_at_unix    INTEGER NOT NULL
);

-- An executor chooses the `receipt_id`, so it names a receipt only together with the executor.
CREATE TABLE receipts (
    receipt_id              TEXT NOT NULL,
    receipt_digest          TEXT UNIQUE NOT NULL,
    capability_digest       TEXT NOT NULL,
    operation_id            TEXT NOT NULL,
    quantity                INTEGER NOT NULL,
    resource_class          TEXT NOT NULL,
    unit                    TEXT NOT NULL,
    executor_identity_id    TEXT NOT NULL,
    executor_key_epoch      INTEGER NOT NULL,
    executor_key_id         TEXT NOT NULL,
    signed_at_unix          INTEGER NOT NULL,
    executed_at_unix        INTEGER NOT NULL,
    time_confidence         TEXT NOT NULL,
    execution_status        TEXT NOT NULL,
    witness_count           INTEGER NOT NULL,
    verified_witness_count  INTEGER NOT NULL,
    canonical_json          TEXT NOT NULL,
    origin                  TEXT NOT NULL,
    received_at_unix        INTEGER NOT NULL,
    PRIMARY KEY (executor_identity_id, receipt_id)
);
CREATE INDEX idx_receipts_capability ON receipts(capability_digest);
CREATE INDEX idx_receipts_operation ON receipts(operation_id);

-- Receipts that a pinned identity signed and that were refused, once for each reason. The signed
-- receipt is in the event `event_seq`. Insert only: a receipt that is accepted later stays here.
CREATE TABLE refused_receipts (
    receipt_digest       TEXT NOT NULL,
    error_code           TEXT NOT NULL,
    capability_digest    TEXT NOT NULL,
    executor_identity_id TEXT NOT NULL,
    receipt_id           TEXT NOT NULL,
    quantity             INTEGER NOT NULL,
    event_seq            INTEGER NOT NULL,
    PRIMARY KEY (receipt_digest, error_code)
);

CREATE TABLE conflicts (
    conflict_id       TEXT PRIMARY KEY,
    capability_id     TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    kind              TEXT NOT NULL,
    severity          TEXT NOT NULL,
    detail_json       TEXT NOT NULL,
    detected_at_unix  INTEGER NOT NULL
);

CREATE TABLE reconciliation_runs (
    run_id           TEXT PRIMARY KEY,
    digest           TEXT NOT NULL,
    generated_at_unix INTEGER NOT NULL,
    report_json      TEXT NOT NULL,
    created_at_unix  INTEGER NOT NULL
);

CREATE TABLE outbox (
    outbox_id        TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    created_at_unix  INTEGER NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    delivered_at_unix INTEGER
);
CREATE INDEX idx_outbox_pending ON outbox(delivered_at_unix);

CREATE TABLE time_anchors (
    anchor_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source              TEXT NOT NULL,
    anchored_at_unix    INTEGER NOT NULL,
    uncertainty_seconds INTEGER NOT NULL,
    recorded_at_unix    INTEGER NOT NULL
);

CREATE TABLE weave_record_salts (
    origin_instance TEXT NOT NULL,
    record_kind     TEXT NOT NULL,
    record_id       TEXT NOT NULL,
    salt            TEXT NOT NULL,
    PRIMARY KEY (origin_instance, record_kind, record_id)
);

CREATE TABLE weave_export_chain (
    origin_instance            TEXT NOT NULL,
    scope                      TEXT NOT NULL,
    epoch                      INTEGER NOT NULL,
    last_manifest_digest       TEXT NOT NULL,
    last_manifest_canonical    TEXT NOT NULL,
    pending_manifest_digest    TEXT,
    pending_manifest_canonical TEXT,
    pending_path               TEXT,
    pending_temp_path          TEXT,
    history_count              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (origin_instance, scope, epoch)
);

CREATE TABLE weave_export_chain_history (
    origin_instance         TEXT NOT NULL,
    scope                   TEXT NOT NULL,
    epoch                   INTEGER NOT NULL,
    seq                     INTEGER NOT NULL,
    manifest_digest         TEXT NOT NULL,
    manifest_canonical      TEXT NOT NULL,
    created_at_unix         INTEGER NOT NULL,
    PRIMARY KEY (origin_instance, scope, epoch, seq)
);

CREATE TABLE weave_record_opaque_ids (
    origin_instance TEXT NOT NULL,
    record_kind     TEXT NOT NULL,
    record_id       TEXT NOT NULL,
    opaque_id       TEXT NOT NULL,
    PRIMARY KEY (origin_instance, record_kind, record_id)
);

-- Received weave-record/1 containers and capabilities derived from received grants (ADR 0007).
-- The originals are content-addressed files under data_dir/weave/intake/.
CREATE TABLE weave_imports (
    import_id                TEXT PRIMARY KEY,
    state                    TEXT NOT NULL CHECK (state IN ('accepted', 'pending')),
    form                     TEXT NOT NULL CHECK (form IN ('directory', 'zip')),
    origin_project           TEXT NOT NULL,
    origin_instance          TEXT NOT NULL,
    manifest_digest          TEXT NOT NULL,
    previous_manifest_digest TEXT,
    previous_import_id       TEXT,
    keyset_digest            TEXT NOT NULL,
    report_sha256            TEXT NOT NULL,
    verdict                  TEXT NOT NULL,
    chain_note               TEXT NOT NULL,
    imported_at_unix         INTEGER NOT NULL,
    accepted_at_unix         INTEGER
);
CREATE INDEX weave_imports_by_manifest ON weave_imports (manifest_digest);

CREATE TABLE weave_import_records (
    import_id               TEXT NOT NULL,
    position                INTEGER NOT NULL,
    origin_project          TEXT,
    origin_instance         TEXT,
    record_id               TEXT,
    kind                    TEXT,
    digest                  TEXT,
    verdict                 TEXT NOT NULL,
    errors                  TEXT NOT NULL,
    notices                 TEXT NOT NULL,
    grant_action            TEXT,
    ticket_ref              TEXT,
    revokes_origin_project  TEXT,
    revokes_origin_instance TEXT,
    revokes_id              TEXT,
    revokes_digest          TEXT,
    effective_at            TEXT,
    revoked_key_id          TEXT,
    revoked_key_reason      TEXT,
    PRIMARY KEY (import_id, position)
);
CREATE INDEX weave_import_records_by_revoked_key ON weave_import_records (revoked_key_id);
CREATE INDEX weave_import_records_by_digest ON weave_import_records (digest);

CREATE TABLE weave_pending_keys (
    import_id     TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    key_type      TEXT NOT NULL,
    PRIMARY KEY (import_id, record_digest)
);

CREATE TABLE weave_chain_heads (
    origin_project  TEXT NOT NULL,
    origin_instance TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    import_id       TEXT NOT NULL,
    PRIMARY KEY (origin_project, origin_instance, manifest_digest)
);

CREATE TABLE weave_intake_journal (
    op_id           TEXT PRIMARY KEY,
    op              TEXT NOT NULL,
    import_id       TEXT,
    temp_path       TEXT,
    started_at_unix INTEGER NOT NULL
);

CREATE TABLE weave_intake_audit (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    at_unix       INTEGER NOT NULL,
    action        TEXT NOT NULL,
    subject       TEXT NOT NULL,
    decision      TEXT NOT NULL,
    code          TEXT,
    detail        TEXT NOT NULL,
    report_sha256 TEXT
);

-- Issuers this device created, by the id of their weave-record/1 key. The validity window is
-- the one written in the declaration, not the one of the trust record.
CREATE TABLE weave_issuer_keys (
    wr_key_id          TEXT PRIMARY KEY,
    issuer_identity_id TEXT NOT NULL,
    label              TEXT NOT NULL,
    wr_public_key      TEXT NOT NULL,
    policy_digest      TEXT NOT NULL,
    valid_from_unix    INTEGER NOT NULL,
    valid_until_unix   INTEGER,
    created_at_unix    INTEGER NOT NULL,
    declaration        BLOB,
    declaration_digest TEXT,
    ingested_at_unix   INTEGER
);
CREATE INDEX weave_issuer_keys_by_issuer ON weave_issuer_keys (issuer_identity_id);

CREATE TABLE weave_grant_derivations (
    grant_digest            TEXT PRIMARY KEY,
    grant_origin_project    TEXT NOT NULL,
    grant_origin_instance   TEXT NOT NULL,
    grant_id                TEXT NOT NULL,
    ticket_ref              TEXT NOT NULL,
    envelope_id             TEXT NOT NULL,
    capability_digest       TEXT NOT NULL UNIQUE,
    issuer_identity_id      TEXT NOT NULL,
    issuer_wr_key_id        TEXT NOT NULL,
    derived_at_unix         INTEGER NOT NULL,
    UNIQUE (grant_origin_project, grant_origin_instance, ticket_ref)
);
"#;
