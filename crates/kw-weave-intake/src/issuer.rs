// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's capability issuer: an identity of its own in a directory outside the database
//! (ADR 0011).
//!
//! ```text
//! D/                 0700
//!   current          symbolic link to the generation in use
//!   gen-<n>/         0700, its files 0600
//!     identity.json  the identity records (kw-identity-records/1); those that do not fit in
//!                    one file follow in identity-2.json, identity-3.json, ...
//!     kw.key         the operational key: signs capabilities and bindings
//!     wr.key         the weave-record/1 key: the grantee of grants, signs the declaration
//!     binding.json   the binding of wr.key to the identity
//! ```
//!
//! `current` is replaced by a rename, so a reader sees the files of one generation and a crash
//! leaves the old one or the new one. An older generation is removed last; one that is left
//! tells that a change of keys did not reach the device's database yet.
//!
//! `weave issuer init` makes the directory and registers the identity through the same function
//! as `kw trust add`, and writes the self-signed `program` declaration of the WR key naming the
//! organization owner. The owner co-signs it with `weave owner cosign-program`
//! ([`kw_bridge_weave::owner::cosign_program`]); `weave issuer ingest` checks both signatures
//! and enables it, after which exports carry the declaration.

use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use crate::store::{self, Layout};
use kw_bridge_weave::record::{self, RecordSpec};
use kw_bridge_weave::wr;
use kw_contract::{
    BindingRole, IdentityChain, IdentityId, IdentityRecordsFile, InteropKeyBinding, KeyRef,
    MAX_CARRIER_BYTES, OpenedRecovery, RecordBody, RecoverReason,
};
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_crypto::{SecretKey, Suite};
use kw_kernel::{
    Device, Held, IssuerTerms, KernelError, KeyChange, RecoverOptions, RecoverySink, RotateOptions,
};
use kw_storage::files;
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// The issuer policy every derived KW-001 capability carries (ADR 0007). Its digest is the
/// `policy_digest` registered with the issuer and written into `authority.policy_digest`.
/// Constraints come from here, never from the grant's audit text.
pub const POLICY_NAME: &str = "koinoweave weave grant derivation/1";
pub const POLICY_MAXIMUM_OFFLINE_USES: u32 = 1;
pub const POLICY_MINIMUM_WITNESSES: u32 = 0;
pub const POLICY_ALLOW_PENDING_REVIEW: bool = true;
pub const POLICY_TIME_POLICY: &str = "STRICT";

/// Canonical policy bytes and their `sha256:` digest.
pub fn policy() -> (Vec<u8>, String) {
    let value = json!({
        "policy": POLICY_NAME,
        "maximum_offline_uses": POLICY_MAXIMUM_OFFLINE_USES,
        "minimum_witnesses": POLICY_MINIMUM_WITNESSES,
        "allow_pending_review": POLICY_ALLOW_PENDING_REVIEW,
        "time_policy": POLICY_TIME_POLICY,
    });
    let bytes = wr::canonical(&value)
        .expect("policy is canonical JSON")
        .into_bytes();
    let digest = crate::sha256_prefixed(&bytes);
    (bytes, digest)
}

fn key_file_error(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::ISSUER_KEY_FILE, message.to_string())
}

fn refused(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::ISSUER_REFUSED, message.to_string())
}

fn kernel(error: KernelError) -> IntakeError {
    refused(format!("[{}] {}", error.code(), error.detail()))
}

/// Read a WR key file: a regular file (no link followed) of ours, closed to others, exactly 32
/// bytes.
pub fn load_key(path: &Path) -> Result<WrSecretKey> {
    let seed = files::read_private(path, 32).map_err(key_file_error)?;
    WrSecretKey::from_secret_bytes(&seed)
        .map_err(|_| key_file_error(format!("{}: not a 32-byte key", path.display())))
}

const CURRENT: &str = "current";
const IDENTITY_FILE: &str = "identity.json";
/// More records than this many files hold are no chain that anybody made.
const MAX_IDENTITY_FILES: usize = 64;
const SIGNING_KEY_FILE: &str = "kw.key";
const WR_KEY_FILE: &str = "wr.key";
const BINDING_FILE: &str = "binding.json";
/// Larger than any secret key.
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;

/// Name of the identity file number `index` (from 0).
fn identity_file_name(index: usize) -> String {
    if index == 0 {
        IDENTITY_FILE.to_owned()
    } else {
        format!("identity-{}.json", index + 1)
    }
}

fn generation_name(number: u32) -> String {
    format!("gen-{number}")
}

fn generation_number(name: &str) -> Option<u32> {
    let number = name.strip_prefix("gen-")?.parse().ok()?;
    (generation_name(number) == name).then_some(number)
}

/// The keys of an issuer, read from its directory and checked against each other.
pub struct IssuerDir {
    path: PathBuf,
    generation: u32,
    chain: IdentityChain,
    signer: KeyRef,
    signing: SecretKey,
    weave: WrSecretKey,
    binding: InteropKeyBinding,
}

impl IssuerDir {
    /// Read the generation in use (`KWW-3016`).
    pub fn open(path: &Path) -> Result<Self> {
        let bad =
            |why: &dyn std::fmt::Display| key_file_error(format!("{}: {why}", path.display()));
        check_dir(path)?;
        let generation = fs::read_link(path.join(CURRENT))
            .ok()
            .and_then(|target| generation_number(target.to_str()?))
            .ok_or_else(|| bad(&"not an issuer directory"))?;
        let dir = path.join(generation_name(generation));
        check_dir(&dir)?;
        let read = |name: &str, limit: usize| {
            files::read_private(&dir.join(name), limit).map_err(key_file_error)
        };

        let first = IdentityRecordsFile::parse(&read(IDENTITY_FILE, MAX_CARRIER_BYTES)?)
            .map_err(|e| bad(&e))?;
        let (id, mut records) = (first.identity_id, first.records);
        for index in 1..MAX_IDENTITY_FILES {
            let name = identity_file_name(index);
            if dir.join(&name).symlink_metadata().is_err() {
                break;
            }
            let more = IdentityRecordsFile::parse(&read(&name, MAX_CARRIER_BYTES)?)
                .map_err(|e| bad(&e))?;
            if more.identity_id != id {
                return Err(bad(&format!("{name} is about {}", more.identity_id)));
            }
            records.extend(more.records);
        }
        let chain = IdentityChain::load(id, &records).map_err(|e| bad(&e))?;
        let signer = chain.current_signer().map_err(|e| bad(&e))?;
        let suite = signer.suite().map_err(|e| bad(&e))?;
        let signing =
            SecretKey::from_secret_bytes(suite, &read(SIGNING_KEY_FILE, MAX_KEY_FILE_BYTES)?)
                .map_err(|e| bad(&format!("{SIGNING_KEY_FILE}: {e}")))?;
        if signing.public_key().key_id() != signer.key_id {
            return Err(bad(&format!("{SIGNING_KEY_FILE} is not the key in force")));
        }
        let weave = load_key(&dir.join(WR_KEY_FILE))?;
        let binding = InteropKeyBinding::parse(&read(BINDING_FILE, MAX_KEY_FILE_BYTES * 4)?)
            .map_err(|e| bad(&e))?;
        // Files of two directories must not be mixed. Every device that stores the binding
        // verifies its signatures.
        if binding.role != BindingRole::Issuer
            || binding.signature.signer != signer
            || binding.wr_key_id != weave.public_key().key_id().as_str()
        {
            return Err(bad(&format!(
                "{BINDING_FILE} does not bind {WR_KEY_FILE} to the key in force"
            )));
        }
        Ok(Self {
            path: path.to_path_buf(),
            generation,
            chain,
            signer,
            signing,
            weave,
            binding,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn identity_id(&self) -> &str {
        self.signer.identity_id.as_str()
    }
    /// The key in force as it stands in signatures.
    pub fn signer(&self) -> &KeyRef {
        &self.signer
    }
    /// The key that grants name as their grantee.
    pub fn wr_key_id(&self) -> String {
        self.weave.public_key().key_id().to_string()
    }
    pub(crate) fn signing_key(&self) -> &SecretKey {
        &self.signing
    }
    /// The public identity records: one file, unless they exceed its size limit. Another device
    /// takes the first with `kw trust add` and the others with `kw identity import`.
    pub fn identity_files(&self) -> Result<Vec<Vec<u8>>> {
        identity_files(&self.chain)
    }

    /// Numbers of the other generations in the directory.
    fn others(&self) -> Result<Vec<u32>> {
        let mut numbers = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let number = entry?.file_name().to_str().and_then(generation_number);
            numbers.extend(number.filter(|number| *number != self.generation));
        }
        Ok(numbers)
    }

    /// Remove generations that were never in use.
    fn discard_unfinished(&self) -> Result<()> {
        for number in self.others()? {
            if number > self.generation {
                fs::remove_dir_all(self.path.join(generation_name(number)))?;
            }
        }
        remove_if_there(&self.path.join(NEXT))?;
        Ok(files::sync_dir(&self.path)?)
    }

    /// Remove the keys that are replaced. The last step of every change.
    fn remove_replaced(&self) -> Result<()> {
        for number in self.others()? {
            fs::remove_dir_all(self.path.join(generation_name(number)))?;
        }
        Ok(files::sync_dir(&self.path)?)
    }

    fn last_change(&self) -> Option<&RecordBody> {
        let head = self.chain.state()?.head?;
        Some(&self.chain.record(&head)?.record().body)
    }
}

/// The new `current` before it gets its name.
const NEXT: &str = ".current.partial";

fn check_dir(path: &Path) -> Result<()> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| key_file_error(format!("{}: {e}", path.display())))?;
    if !meta.is_dir() {
        return Err(key_file_error(format!(
            "{}: not a directory",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(key_file_error(format!(
            "{}: permissions {mode:o} are too open; the directory must be 0700",
            path.display()
        )));
    }
    Ok(())
}

fn remove_if_there(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn identity_files(chain: &IdentityChain) -> Result<Vec<Vec<u8>>> {
    let files = kw_kernel::identity_files(chain).map_err(kernel)?;
    if files.len() > MAX_IDENTITY_FILES {
        return Err(refused("the identity has too many records"));
    }
    Ok(files)
}

/// Write one complete generation durably. `identity` is `identity_files(&change.chain)`, made
/// before the recovery file, because it can fail.
fn write_generation(
    dir: &Path,
    identity: &[Vec<u8>],
    change: &KeyChange,
    kept: Option<&WrSecretKey>,
) -> Result<()> {
    let weave = change
        .new_weave
        .as_ref()
        .or(kept)
        .ok_or_else(|| refused("no weave-record/1 key"))?;
    let binding = change.binding.to_canonical().map_err(refused)?;
    files::private_dir(dir)?;
    for (index, file) in identity.iter().enumerate() {
        files::write_new(&dir.join(identity_file_name(index)), file)?;
    }
    files::write_new(
        &dir.join(SIGNING_KEY_FILE),
        &change.signing.to_secret_bytes(),
    )?;
    files::write_new(&dir.join(WR_KEY_FILE), &weave.to_secret_bytes())?;
    files::write_new(&dir.join(BINDING_FILE), binding.as_bytes())?;
    Ok(())
}

/// Make the issuer directory `path` with its first generation: completely, under another name,
/// then renamed.
fn create_dir(
    path: &Path,
    identity: &[Vec<u8>],
    change: &KeyChange,
    kept: Option<&WrSecretKey>,
) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| refused(format!("{}: no directory name", path.display())))?;
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    hidden.push(".partial");
    let temp = path.with_file_name(hidden);
    // What an interrupted init left: keys that nobody else ever saw.
    if temp.symlink_metadata().is_ok() {
        fs::remove_dir_all(&temp)?;
    }
    files::private_dir(&temp)?;
    write_generation(&temp.join(generation_name(1)), identity, change, kept)?;
    std::os::unix::fs::symlink(generation_name(1), temp.join(CURRENT))?;
    files::sync_dir(&temp)?;
    crate::fault("N-dir-written");
    check_absent(path)?;
    fs::rename(&temp, path)?;
    files::sync_dir(path.parent().unwrap_or(Path::new("")))?;
    crate::fault("N-dir-renamed");
    Ok(())
}

fn check_absent(path: &Path) -> Result<()> {
    if path.symlink_metadata().is_ok() {
        return Err(refused(format!("{} already exists", path.display())));
    }
    Ok(())
}

fn owner_declaration(data_dir: &Path) -> Result<(String, Value)> {
    let path = data_dir.join(kw_bridge_weave::OWNER_DECLARATION_COPY_PATH);
    let bytes = fs::read(&path).map_err(|_| {
        refused("the organization owner declaration is missing; run `kw weave owner cosign` first")
    })?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| refused(format!("owner declaration: {e}")))?;
    let key = value
        .pointer("/body/key")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("owner declaration has no key"))?
        .to_owned();
    Ok((key, value))
}

/// The self-signed `program` declaration of an issuer's WR key.
pub fn declaration(key: &WrSecretKey, owner_key_id: &str, recorded_at: &str) -> Result<Vec<u8>> {
    let key_id = key.public_key().key_id().to_string();
    let suffix = key_id.strip_prefix("ed25519:").unwrap_or(&key_id);
    let spec = RecordSpec {
        kind: kw_bridge_weave::KIND_KEY_DECLARED.to_owned(),
        id: format!("koinoweave-issuer-key-declared-{suffix}"),
        origin_instance: key_id.clone(),
        actor_type: "program".to_owned(),
        actor_key: key_id.clone(),
        stage: "accepted".to_owned(),
        recorded_at: recorded_at.to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": key_id,
            "key_type": "program",
            "owner": owner_key_id,
            "public_key": wr::b64_encode(key.public_key().as_bytes()),
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    };
    let mut value = record::build(&spec)?;
    record::sign(&mut value, key)?;
    Ok(record::file_bytes(&value)?)
}

/// How this device registers an issuer. The same values finish an interrupted registration.
#[derive(Clone, Debug)]
pub struct Registration<'a> {
    pub label: &'a str,
    /// Derived capabilities rest on a classical signature only: the grant's. The operator has to
    /// accept that (`accepted_assurance` of the trust record).
    pub accept_classical_provenance: bool,
    /// End of the trust record; without one it has no bounds.
    pub valid_until: Option<i64>,
    /// Where the self-signed declaration of the WR key goes (`None`:
    /// [`default_declaration_path`]). Only a file with the same bytes may be there.
    pub declaration_out: Option<&'a Path>,
}

/// Where the declaration of the WR key goes if nobody says otherwise: beside the issuer
/// directory, as `<name>.declaration.json`. The WR keys made by later recoveries get a name with
/// the epoch their recovery started, `<name>.declaration-<epoch>.json`, so the declaration of
/// the replaced key, which is still there, is not in the way.
pub fn default_declaration_path(dir: &Path, key_epoch: u32) -> Result<PathBuf> {
    // Rotations count in the lower half of an epoch and recoveries in the upper half (KW-004).
    let recovered = key_epoch & !0xffff;
    let mut name = dir
        .file_name()
        .ok_or_else(|| {
            refused(format!(
                "{}: no directory name to make the name of the declaration from; use \
                 --declaration-out",
                dir.display()
            ))
        })?
        .to_owned();
    if recovered == 0 {
        name.push(".declaration.json");
    } else {
        name.push(format!(".declaration-{recovered}.json"));
    }
    Ok(dir.with_file_name(name))
}

fn declaration_path(chosen: Option<&Path>, dir: &Path, key_epoch: u32) -> Result<PathBuf> {
    match chosen {
        Some(path) => Ok(path.to_path_buf()),
        None => default_declaration_path(dir, key_epoch),
    }
}

/// Public facts after a command that wrote an issuer directory.
#[derive(Clone, Debug)]
pub struct IssuerReport {
    pub path: PathBuf,
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    pub wr_key_id: String,
    pub policy_digest: String,
    /// This device knows the identity, its key in force and the binding of the WR key. `false`
    /// only after a recovery on a device without this issuer: register it with `--adopt`.
    pub registered: bool,
    /// The declaration to have co-signed by the owner and ingested; `None` if the WR key's
    /// declaration is ingested already.
    pub declaration_path: Option<PathBuf>,
    /// An earlier, interrupted change was finished; no other one was made.
    pub finished_interrupted: bool,
}

fn check_registration(registration: &Registration) -> Result<()> {
    if registration.accept_classical_provenance {
        return Ok(());
    }
    Err(refused(
        "what this issuer signs rests on the classical Ed25519 signature of a grant; confirm that \
         with --accept-classical-provenance",
    ))
}

/// `kw weave issuer init`: make a new issuer identity in the new directory `path` and register it.
/// `adopt_wr_key` is an existing WR key file (0600) to use instead of a new key.
///
/// After an error or a crash with `path` in place, [`adopt`] finishes the registration. Without
/// `path` nothing was used yet: delete the recovery file and start again.
pub fn init(
    device: &mut Device,
    path: &Path,
    suite: Suite,
    adopt_wr_key: Option<&Path>,
    recovery: &dyn RecoverySink,
    registration: &Registration,
    now: i64,
) -> Result<IssuerReport> {
    check_registration(registration)?;
    owner_declaration(device.data_dir())?;
    let _lock = store::lock(&Layout::new(device.data_dir()))?;
    check_absent(path)?;
    check_absent(&declaration_path(registration.declaration_out, path, 0)?)?;
    let adopted = adopt_wr_key.map(load_key).transpose()?;
    if let Some(key) = &adopted {
        let conn = device.storage().connection();
        let key_id = key.public_key().key_id().to_string();
        if get(conn, &key_id)?.is_some() || kw_storage::wr_key_owner(conn, &key_id)?.is_some() {
            return Err(refused(format!("{key_id} belongs to an identity already")));
        }
    }
    recovery.check(device.data_dir()).map_err(kernel)?;
    let policy = device.crypto_policy().map_err(kernel)?;
    let change =
        kw_kernel::new_identity(BindingRole::Issuer, suite, adopted.as_ref(), now, &policy)
            .map_err(kernel)?;
    let identity = identity_files(&change.chain)?;
    let recovery_key = change
        .new_recovery_key
        .as_ref()
        .ok_or_else(|| refused("a new identity without a recovery key"))?;
    recovery
        .store(&change.chain, recovery_key)
        .map_err(kernel)?;
    crate::fault("N-recovery-stored");
    create_dir(path, &identity, &change, adopted.as_ref())?;
    register(device, &IssuerDir::open(path)?, registration, now)
}

/// `kw weave issuer init --adopt D`: register the issuer of an existing directory, for example
/// after an interrupted init or on another device of the operator. Makes no key and no signature
/// but the declaration's, which comes out the same each time.
pub fn adopt(
    device: &mut Device,
    path: &Path,
    registration: &Registration,
    now: i64,
) -> Result<IssuerReport> {
    check_registration(registration)?;
    owner_declaration(device.data_dir())?;
    let _lock = store::lock(&Layout::new(device.data_dir()))?;
    let dir = IssuerDir::open(path)?;
    dir.discard_unfinished()?;
    let report = register(device, &dir, registration, now)?;
    dir.remove_replaced()?;
    Ok(report)
}

fn register(
    device: &mut Device,
    dir: &IssuerDir,
    registration: &Registration,
    now: i64,
) -> Result<IssuerReport> {
    let (_, policy_digest) = policy();
    let known = get(device.storage().connection(), &dir.wr_key_id())?;
    if let Some(row) = known
        && (row.issuer_identity_id != dir.identity_id()
            || row.wr_public_key != wr::b64_encode(dir.weave.public_key().as_bytes())
            || row.policy_digest != policy_digest)
    {
        return Err(refused(format!(
            "{} is registered as another issuer",
            row.wr_key_id
        )));
    }
    // The same function as `kw trust add`. It accepts a repetition with the same terms, and never
    // brings back a trust record that was revoked.
    device
        .add_trusted_issuer_files(
            dir.identity_id(),
            &dir.identity_files()?,
            IssuerTerms {
                label: registration.label.to_owned(),
                accepted_policy_digests: vec![policy_digest],
                accept_classical_provenance: registration.accept_classical_provenance,
                accept_unestablished_provenance: false,
                valid_from_unix: None,
                valid_until_unix: registration.valid_until,
            },
        )
        .map_err(kernel)?;
    crate::fault("N-after-register");
    let out = declaration_path(
        registration.declaration_out,
        &dir.path,
        dir.signer.key_epoch,
    )?;
    publish(device, dir, Some(&out), now)
}

/// Bring the device's database to the state of the directory. Everything here can be repeated.
/// Without `declaration_out` no declaration is written.
fn publish(
    device: &mut Device,
    dir: &IssuerDir,
    declaration_out: Option<&Path>,
    now: i64,
) -> Result<IssuerReport> {
    let id = dir.identity_id();
    for file in dir.identity_files()? {
        let report = device.import_identity_records(&file).map_err(kernel)?;
        if let Some(issue) = report.issues.first() {
            return Err(refused(format!("{id}: {issue:?}")));
        }
    }
    check_in_force(device, dir)?;
    crate::fault("N-after-records");
    let binding = dir.binding.to_canonical().map_err(refused)?;
    device
        .store_issuer_binding(binding.as_bytes())
        .map_err(kernel)?;
    crate::fault("N-after-binding");

    let conn = device.storage().connection();
    let wr_key_id = dir.wr_key_id();
    let trust = kw_storage::get_trust_issuer(conn, id)?
        .ok_or_else(|| refused(format!("{id}: not registered; run init with --adopt")))?;
    let (_, policy_digest) = policy();
    conn.execute(
        "INSERT OR IGNORE INTO weave_issuer_keys (wr_key_id, issuer_identity_id, label, \
         wr_public_key, policy_digest, valid_from_unix, valid_until_unix, created_at_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        rusqlite::params![
            wr_key_id,
            id,
            trust.label,
            wr::b64_encode(dir.weave.public_key().as_bytes()),
            policy_digest,
            now,
            trust.valid_until_unix,
            now
        ],
    )?;
    crate::fault("N-after-row");
    let row = get(conn, &wr_key_id)?
        .filter(|row| row.issuer_identity_id == id)
        .ok_or_else(|| refused(format!("{wr_key_id} is registered as another issuer")))?;

    let mut declaration_path = None;
    if row.declaration_digest.is_none()
        && let Some(out) = declaration_out
    {
        let (owner, _) = owner_declaration(device.data_dir())?;
        // The time of the row, so a repetition gives the same bytes.
        let bytes = declaration(&dir.weave, &owner, &wr::ts_from_unix(row.created_at_unix)?)?;
        if out.symlink_metadata().is_err() {
            files::write_new(out, &bytes)?;
        } else if fsio::read_regular(out, crate::MAX_DECLARATION_BYTES)? != bytes {
            return Err(refused(format!(
                "{} already exists with other content",
                out.display()
            )));
        }
        crate::fault("N-after-declaration");
        declaration_path = Some(out.to_path_buf());
    }
    Ok(IssuerReport {
        registered: true,
        declaration_path,
        ..facts(dir)
    })
}

fn facts(dir: &IssuerDir) -> IssuerReport {
    IssuerReport {
        path: dir.path.clone(),
        identity_id: dir.identity_id().to_owned(),
        key_epoch: dir.signer.key_epoch,
        key_id: dir.signer.key_id.to_string(),
        suite: dir.signer.suite.clone(),
        wr_key_id: dir.wr_key_id(),
        policy_digest: policy().1,
        registered: false,
        declaration_path: None,
        finished_interrupted: false,
    }
}

/// The key of the directory must be the one in force according to every record known here.
pub(crate) fn check_in_force(device: &Device, dir: &IssuerDir) -> Result<()> {
    let id = &dir.signer.identity_id;
    let conn = device.storage().connection();
    if !is_pinned(conn, id.as_str())? {
        return Err(refused(format!("{id}: not registered on this device")));
    }
    let chain = kw_storage::load_identity_chain(conn, id)?;
    let current = chain.current_signer().map_err(refused)?;
    if current == dir.signer {
        return Ok(());
    }
    Err(refused(format!(
        "{}: its key (epoch {}) is not the one in force (epoch {}). If the directory is newer, \
         finish with `kw weave issuer init --adopt`; if it is an old copy, it needs a recovery",
        dir.path.display(),
        dir.signer.key_epoch,
        current.key_epoch
    )))
}

fn is_pinned(conn: &Connection, id: &str) -> Result<bool> {
    Ok(kw_storage::get_identity(conn, id)?.is_some())
}

fn is_registered(device: &Device, dir: &IssuerDir) -> Result<bool> {
    let conn = device.storage().connection();
    Ok(kw_storage::get_trust_issuer(conn, dir.identity_id())?.is_some())
}

/// What this device knows about an identity, as input for a change of its keys.
fn device_records(device: &Device, id: &str) -> Result<Vec<Vec<u8>>> {
    if is_pinned(device.storage().connection(), id)? {
        device.export_identity(id).map_err(kernel)
    } else {
        Ok(Vec::new())
    }
}

/// Was the last change of keys in the directory of this kind, and did it stop before its end?
fn is_unfinished(device: &Device, dir: &IssuerDir, kind: Option<RecoverReason>) -> Result<bool> {
    let same_kind = match (dir.last_change(), kind) {
        (Some(RecordBody::Rotate { .. }), None) => true,
        (Some(RecordBody::Recover { reason, .. }), Some(wanted)) => *reason == wanted,
        _ => false,
    };
    if !same_kind {
        return Ok(false);
    }
    if dir.others()?.iter().any(|number| *number < dir.generation) {
        return Ok(true);
    }
    let conn = device.storage().connection();
    let id = dir.chain.identity_id();
    let head = dir.chain.state().and_then(|state| state.head);
    if !is_pinned(conn, id.as_str())? {
        return Ok(false);
    }
    let known = kw_storage::load_identity_chain(conn, id)?;
    Ok(head.is_some_and(|head| known.record(&head).is_none()))
}

/// Publish a change that is in the directory and remove the keys it replaced.
fn finish(
    device: &mut Device,
    dir: &IssuerDir,
    declaration_out: Option<&Path>,
    now: i64,
) -> Result<IssuerReport> {
    let report = if is_registered(device, dir)? {
        publish(device, dir, declaration_out, now)?
    } else {
        facts(dir)
    };
    crate::fault("G-published");
    dir.remove_replaced()?;
    Ok(report)
}

/// Write the changed keys as the next generation and switch to it.
fn switch(dir: IssuerDir, identity: &[Vec<u8>], change: &KeyChange) -> Result<IssuerDir> {
    let number = dir
        .generation
        .checked_add(1)
        .ok_or_else(|| refused("no generation number left"))?;
    let name = generation_name(number);
    write_generation(&dir.path.join(&name), identity, change, Some(&dir.weave))?;
    crate::fault("G-written");
    let next = dir.path.join(NEXT);
    std::os::unix::fs::symlink(&name, &next)?;
    files::sync_dir(&dir.path)?;
    fs::rename(&next, dir.path.join(CURRENT))?;
    files::sync_dir(&dir.path)?;
    crate::fault("G-switched");
    IssuerDir::open(&dir.path)
}

/// `kw identity rotate --issuer-dir D`: replace the operational key of the issuer. The WR key
/// stays, so grants to it, its declaration and stored derivations keep their meaning.
///
/// Repeated after a crash it finishes the interrupted rotation and makes no second one
/// (`finished_interrupted`).
pub fn rotate(
    device: &mut Device,
    path: &Path,
    options: &RotateOptions,
    now: i64,
) -> Result<IssuerReport> {
    let _lock = store::lock(&Layout::new(device.data_dir()))?;
    let dir = IssuerDir::open(path)?;
    if !is_registered(device, &dir)? {
        return Err(refused(format!(
            "{}: not registered on this device; run init with --adopt first",
            dir.identity_id()
        )));
    }
    dir.discard_unfinished()?;
    let unfinished = is_unfinished(device, &dir, None)?;
    let before = finish(device, &dir, None, now)?;
    if unfinished {
        return Ok(IssuerReport {
            finished_interrupted: true,
            ..before
        });
    }
    let mut options = options.clone();
    options
        .newer_records
        .extend(device_records(device, dir.identity_id())?);
    let policy = device.crypto_policy().map_err(kernel)?;
    let change = kw_kernel::rotate_identity(
        &dir.chain,
        &dir.signing,
        &dir.weave,
        BindingRole::Issuer,
        &options,
        now,
        &policy,
    )
    .map_err(kernel)?;
    let identity = identity_files(&change.chain)?;
    let dir = switch(dir, &identity, &change)?;
    finish(device, &dir, None, now)
}

/// `kw identity recover --issuer-dir D`: replace the operational key by the authority of the
/// recovery key. `path` may be missing (lost with its machine) and is made then.
///
/// The WR key is replaced too, except for `algorithm-failure` with the directory at hand. A new
/// WR key needs a new co-signed declaration, and grants to the old one cannot be derived any
/// more. `recovery` keeps the recovery key with the new chain, also if the key stays the same.
///
/// Repeated after a crash behind the switch it finishes the interrupted recovery. Before that
/// nothing has changed: delete the new recovery file, keep the old one and start again.
/// `declaration_out` as in [`Registration`]; it is only looked at if there is a declaration to
/// write.
pub fn recover(
    device: &mut Device,
    path: &Path,
    opened: &OpenedRecovery,
    options: &RecoverOptions,
    recovery: &dyn RecoverySink,
    declaration_out: Option<&Path>,
    now: i64,
) -> Result<IssuerReport> {
    let _lock = store::lock(&Layout::new(device.data_dir()))?;
    let id = opened.chain.identity_id().clone();
    let held = if path.symlink_metadata().is_ok() {
        Some(IssuerDir::open(path)?)
    } else {
        None
    };
    if let Some(dir) = &held {
        if *dir.chain.identity_id() != id {
            return Err(refused(format!("the recovery file belongs to {id}")));
        }
        dir.discard_unfinished()?;
        if is_unfinished(device, dir, Some(options.reason))? {
            let out = declaration_path(declaration_out, &dir.path, dir.signer.key_epoch)?;
            return Ok(IssuerReport {
                finished_interrupted: true,
                ..finish(device, dir, Some(&out), now)?
            });
        }
        // Not beside the keys that it is the way out for.
        recovery.check(&dir.path).map_err(kernel)?;
    }
    recovery.check(device.data_dir()).map_err(kernel)?;
    let mut options = options.clone();
    options
        .newer_records
        .extend(device_records(device, id.as_str())?);
    let policy = device.crypto_policy().map_err(kernel)?;
    let change = kw_kernel::recover_identity(
        opened,
        held.as_ref().map(|dir| Held {
            chain: &dir.chain,
            signer: &dir.signer,
            weave: &dir.weave,
        }),
        BindingRole::Issuer,
        &options,
        now,
        &policy,
    )
    .map_err(kernel)?;
    let identity = identity_files(&change.chain)?;
    let out = declaration_path(
        declaration_out,
        path,
        change.chain.current_signer().map_err(refused)?.key_epoch,
    )?;
    if writes_declaration(device, &id, held.as_ref(), &change)? {
        check_absent(&out)?;
    }
    let recovery_key = change.new_recovery_key.as_ref();
    recovery
        .store(&change.chain, recovery_key.unwrap_or(&opened.recovery_key))
        .map_err(kernel)?;
    crate::fault("G-recovery-stored");
    let dir = match held {
        Some(dir) => switch(dir, &identity, &change)?,
        None => {
            create_dir(path, &identity, &change, None)?;
            IssuerDir::open(path)?
        }
    };
    finish(device, &dir, Some(&out), now)
}

/// Will [`finish`] write a declaration after this recovery? Not on a device that does not know
/// the issuer, and not if the WR key stays and its declaration is ingested.
fn writes_declaration(
    device: &Device,
    id: &IdentityId,
    held: Option<&IssuerDir>,
    change: &KeyChange,
) -> Result<bool> {
    let conn = device.storage().connection();
    if kw_storage::get_trust_issuer(conn, id.as_str())?.is_none() {
        return Ok(false);
    }
    let kept = held.filter(|_| change.new_weave.is_none());
    let row = kept.map(|dir| get(conn, &dir.wr_key_id())).transpose()?;
    Ok(row
        .flatten()
        .is_none_or(|row| row.declaration_digest.is_none()))
}

/// One registered issuer key.
#[derive(Clone, Debug)]
pub struct IssuerRow {
    pub wr_key_id: String,
    pub issuer_identity_id: String,
    pub label: String,
    pub wr_public_key: String,
    pub policy_digest: String,
    pub created_at_unix: i64,
    pub declaration_digest: Option<String>,
}

pub fn get(conn: &Connection, wr_key_id: &str) -> Result<Option<IssuerRow>> {
    Ok(conn
        .query_row(
            "SELECT wr_key_id, issuer_identity_id, label, wr_public_key, policy_digest, \
             created_at_unix, declaration_digest FROM weave_issuer_keys WHERE wr_key_id = ?1",
            [wr_key_id],
            |row| {
                Ok(IssuerRow {
                    wr_key_id: row.get(0)?,
                    issuer_identity_id: row.get(1)?,
                    label: row.get(2)?,
                    wr_public_key: row.get(3)?,
                    policy_digest: row.get(4)?,
                    created_at_unix: row.get(5)?,
                    declaration_digest: row.get(6)?,
                })
            },
        )
        .optional()?)
}

pub fn list_ingested(conn: &Connection) -> Result<Vec<String>> {
    let mut statement = conn.prepare(
        "SELECT wr_key_id FROM weave_issuer_keys WHERE declaration IS NOT NULL ORDER BY wr_key_id",
    )?;
    let rows = statement
        .query_map([], |row| row.get(0))?
        .collect::<std::result::Result<Vec<String>, _>>()?;
    Ok(rows)
}

/// `kw weave issuer ingest <cosigned declaration>`: check the declaration is the registered
/// issuer key's `program` declaration owned by this device's owner, signed by the key itself
/// and co-signed by the owner (exactly two signatures), then enable it.
pub fn ingest(device: &Device, bytes: &[u8], now: i64) -> Result<String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| refused(format!("not JSON: {e}")))?;
    if record::file_bytes(&value)? != bytes {
        return Err(refused("not a canonical record file".to_owned()));
    }
    let text = |pointer: &str| value.pointer(pointer).and_then(Value::as_str).unwrap_or("");
    let key_id = text("/body/key").to_owned();
    let conn = device.storage().connection();
    let Some(row) = get(conn, &key_id)? else {
        return Err(refused(format!(
            "{key_id}: not a registered issuer key (run `kw weave issuer init`)"
        )));
    };
    let (owner, owner_declaration) = owner_declaration(device.data_dir())?;
    if text("/kind") != kw_bridge_weave::KIND_KEY_DECLARED
        || text("/body/key_type") != "program"
        || text("/actor/type") != "program"
        || text("/actor/key") != key_id
        || text("/body/owner") != owner
    {
        return Err(refused(format!(
            "{key_id}: not a program declaration owned by {owner}"
        )));
    }
    if text("/body/public_key") != row.wr_public_key {
        return Err(refused(
            "declared public key differs from the registered key".to_owned(),
        ));
    }
    let key = |text: &str| WrPublicKey::from_bytes(&wr::b64_decode(text)?).ok();
    let own = key(&row.wr_public_key)
        .filter(|own| own.key_id().as_str() == key_id)
        .ok_or_else(|| refused("registered public key is malformed"))?;
    let owner_key = record::declared_key(&owner_declaration)
        .filter(|declared| declared.key_id().as_str() == owner)
        .ok_or_else(|| refused("owner public key is malformed"))?;
    let sigs = value
        .get("sigs")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if sigs != 2
        || !record::verify_signature(&value, &own)?
        || !record::verify_signature(&value, &owner_key)?
    {
        return Err(refused(
            "the declaration must carry exactly the issuer's own signature and the owner co-signature"
                .to_owned(),
        ));
    }
    let digest = wr::record_digest(&value)?;
    if let Some(existing) = &row.declaration_digest {
        if existing == &digest {
            return Ok(digest);
        }
        return Err(refused(format!(
            "{key_id}: a different declaration ({existing}) is already ingested; one key id, one declaration"
        )));
    }
    conn.execute(
        "UPDATE weave_issuer_keys SET declaration = ?2, declaration_digest = ?3, ingested_at_unix = ?4 \
         WHERE wr_key_id = ?1",
        rusqlite::params![key_id, bytes, digest, now],
    )?;
    Ok(digest)
}
