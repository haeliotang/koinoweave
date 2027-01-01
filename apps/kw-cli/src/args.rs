// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The command line of `kw`. Passphrases are never arguments: they come from a private file or
//! the terminal.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "kw",
    version,
    about = "Koinoweave offline edge CLI (capabilities, deliveries, receipts, replay)"
)]
pub struct Cli {
    /// Device data directory. Only `kw init` and `kw identity recover --new-device` create it.
    #[arg(
        long,
        global = true,
        env = "KW_DATA_DIR",
        default_value = "./kw-device"
    )]
    pub data_dir: PathBuf,
    /// Machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a device: a new identity in a new data directory.
    ///
    /// The recovery key is written only to the recovery file. Keep that file and its passphrase
    /// away from this device: without them a lost or stolen key cannot be replaced.
    Init {
        #[command(flatten)]
        recovery: NewRecovery,
        /// Passphrase of the recovery file, in a file only you can read (0600). Without it the
        /// passphrase is asked for on the terminal.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, default_value = "koinod")]
        name: String,
        /// Signature suite of the device key.
        #[arg(long, default_value = "id-MLDSA87-ECDSA-P384-SHA512")]
        suite: String,
    },
    /// Device status summary.
    Status,
    /// This device's identity and its keys; public records of identities.
    Identity {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },
    /// The key-encryption key that seals the secrets on this device.
    Keystore {
        #[command(subcommand)]
        cmd: KeystoreCmd,
    },
    /// Which signature suites this device uses and accepts.
    CryptoPolicy {
        #[command(subcommand)]
        cmd: CryptoPolicyCmd,
    },
    /// The event ledger of this device.
    Ledger {
        #[command(subcommand)]
        cmd: LedgerCmd,
    },
    /// Capability issuers this device trusts.
    Trust {
        #[command(subcommand)]
        cmd: TrustCmd,
    },
    /// Devices whose receipts and witness signatures this device accepts.
    Peer {
        #[command(subcommand)]
        cmd: PeerCmd,
    },
    /// Local time anchors for offline validity-window decisions.
    Time {
        #[command(subcommand)]
        cmd: TimeCmd,
    },
    /// Physical stock registration.
    Stock {
        #[command(subcommand)]
        cmd: StockCmd,
    },
    /// KW-001 capability envelopes.
    Capability {
        #[command(subcommand)]
        cmd: CapabilityCmd,
    },
    /// Two-phase offline delivery (prepare -> witnesses sign -> commit).
    Delivery {
        #[command(subcommand)]
        cmd: DeliveryCmd,
    },
    /// KW-002 execution receipts.
    Receipt {
        #[command(subcommand)]
        cmd: ReceiptCmd,
    },
    /// Offline bundle framing and QR/text exchange (KW-003).
    Bundle {
        #[command(subcommand)]
        cmd: BundleCmd,
    },
    /// Reconcile observed receipts against known capabilities (provisional).
    ///
    /// A capability with a conflict cannot be used any more. Receipts that a known identity
    /// signed and this device does not accept are listed apart: they are not counted and change
    /// nothing, but they need review.
    Reconcile,
    /// Deterministic replay and projection verification.
    Replay,
    /// Opt-in audit export with the whole ledger (Traceweave-style carrier).
    Audit {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// The retired `weave-record/1`: what was received, and the keys for it. Nothing is exported.
    Weave {
        #[command(subcommand)]
        cmd: WeaveCmd,
    },
    /// Exchange with other operators through `weave-record/2` containers.
    Weave2 {
        #[command(subcommand)]
        cmd: Weave2Cmd,
    },
    /// Test/demo tooling; not part of the deployed protocol.
    Dev {
        #[command(subcommand)]
        cmd: DevCmd,
    },
}

#[derive(Subcommand)]
pub enum WeaveCmd {
    /// Stopped: `weave-record/1` is not written any more. Use `kw weave2 export`.
    Export {
        /// Old options are taken and not looked at, so that old scripts get the reason.
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        ignored: Vec<std::ffi::OsString>,
    },
    /// Operator owner-key operations. Owner keys stay outside the database.
    Owner {
        #[command(subcommand)]
        cmd: OwnerCmd,
    },
    /// The device-local weave-record keyset used to verify received containers.
    ///
    /// This is not the KW-001 capability issuer trust registry (`kw trust add`): the keyset
    /// holds human and organization key declarations from other projects, handed to the
    /// embedded verifier exactly as files.
    Keyset {
        #[command(subcommand)]
        cmd: KeysetCmd,
    },
    /// Containers that would verify if their own root declarations were trusted.
    Pending {
        #[command(subcommand)]
        cmd: PendingCmd,
    },
    /// Verify and store a received weave-record/1 container (directory or .zip).
    ///
    /// Exit codes: 0 accepted, 1 rejected, 2 usage error, 3 pending trust, 4 accepted fork.
    Import {
        /// Container directory or .zip file.
        input: PathBuf,
        /// `weave-record/1` is retired, so this command is off by default. Allows it once.
        #[arg(long = "accept-retired-weave-1")]
        accept_retired: bool,
    },
    /// Re-verify a stored import with the keyset of its time and compare the report bytes.
    Verify {
        /// Import id printed by `kw weave import`.
        import_id: String,
    },
    /// List received Axioweave grants and whether each can be derived.
    Grants,
    /// The operator's KW-001 capability issuer for grant derivation.
    Issuer {
        #[command(subcommand)]
        cmd: IssuerCmd,
    },
    /// Derive KW-001 capabilities from received grants.
    Grant {
        #[command(subcommand)]
        cmd: GrantCmd,
    },
}

#[derive(Subcommand)]
pub enum KeysetCmd {
    /// Add one human or organization `weave.key.declared` file (one file per key id).
    Add { file: PathBuf },
    /// List the keyset files.
    List,
    /// Remove the declaration of a key id.
    Remove { key_id: String },
}

#[derive(Subcommand)]
pub enum PendingCmd {
    /// List pending containers and the root declarations they would need trusted.
    List,
    /// Re-judge a pending container with the current keyset; accepted only if valid.
    Promote {
        import_id: String,
        /// `weave-record/1` is retired, so this command is off by default. Allows it once.
        #[arg(long = "accept-retired-weave-1")]
        accept_retired: bool,
    },
    /// Drop a pending container and its stored bytes.
    Drop { import_id: String },
}

#[derive(Subcommand)]
pub enum IssuerCmd {
    /// Create an issuer identity in a new directory, trust it on this device and write the
    /// self-signed `program` declaration of its weave-record key for the owner to co-sign.
    ///
    /// Change its keys later with `kw identity rotate|recover --issuer-dir`.
    Init {
        /// Issuer directory to create (0700). Keep it off the device when it is not in use.
        #[arg(long, required_unless_present = "adopt")]
        out: Option<PathBuf>,
        /// Register an existing issuer directory instead: after an interrupted init, rotation or
        /// recovery, or on another device. Makes no keys.
        #[arg(long, conflicts_with_all = ["out", "recovery_out", "passphrase_file", "suite", "adopt_wr_key"])]
        adopt: Option<PathBuf>,
        #[arg(long)]
        label: String,
        /// Recovery file of the issuer to create (0600, never replaced).
        #[arg(long, required_unless_present = "adopt")]
        recovery_out: Option<PathBuf>,
        /// Passphrase of the recovery file, in a file only you can read (0600). Without it the
        /// passphrase is asked for on the terminal.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Signature suite of the issuer key (default: id-MLDSA87-ECDSA-P384-SHA512).
        #[arg(long)]
        suite: Option<String>,
        /// Use an existing weave-record key file (0600, 32 bytes) instead of a new key.
        #[arg(long)]
        adopt_wr_key: Option<PathBuf>,
        /// Mandatory: derived capabilities rest on the classical Ed25519 signature of a grant.
        #[arg(long)]
        accept_classical_provenance: bool,
        /// Declaration file to write (default: `<issuer-dir>.declaration.json`, for the key of a
        /// recovery `<issuer-dir>.declaration-<epoch>.json`).
        #[arg(long)]
        declaration_out: Option<PathBuf>,
        /// End of the issuer registration window (RFC 3339).
        #[arg(long)]
        valid_until: Option<String>,
    },
    /// Enable the issuer after the owner co-signed its declaration.
    Ingest { file: PathBuf },
}

#[derive(Subcommand)]
pub enum GrantCmd {
    /// Derive one KW-001 capability from a received grant and admit it like
    /// `kw capability import`.
    Derive {
        /// The grant's record digest (`sha256:<64 hex>`), as listed by `kw weave grants`.
        #[arg(long)]
        grant: String,
        /// Issuer directory created by `kw weave issuer init`.
        #[arg(long)]
        issuer_dir: PathBuf,
        /// KW-001 file to write.
        #[arg(long)]
        out: PathBuf,
        /// `weave-record/1` is retired, so this command is off by default. Allows it once.
        #[arg(long = "accept-retired-weave-1")]
        accept_retired: bool,
    },
}

#[derive(Subcommand)]
pub enum OwnerCmd {
    /// Create an organization owner key and its self-signed declaration.
    Init {
        /// Private owner-key directory to create (owner.key is 0600).
        #[arg(long)]
        out: PathBuf,
        /// Public keyset directory to give to the receiver (default: `<out>.keyset`).
        #[arg(long)]
        keyset_out: Option<PathBuf>,
    },
    /// Add the owner co-signature to the device key declaration.
    Cosign {
        /// Private owner-key directory created by `weave owner init`.
        #[arg(long)]
        owner_dir: PathBuf,
        /// Replace an existing device declaration with a new declaration id.
        #[arg(long)]
        replace: bool,
    },
    /// Add the owner co-signature to a capability issuer's `program` key declaration.
    CosignProgram {
        /// Private owner-key directory created by `weave owner init`.
        #[arg(long)]
        owner_dir: PathBuf,
        /// Self-signed declaration written by `weave issuer init`.
        #[arg(long)]
        declaration: PathBuf,
        /// Co-signed declaration to write (never replaced).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
pub struct NewRecovery {
    /// Recovery file to create (0600, never replaced, not inside the data directory).
    #[arg(long)]
    pub recovery_out: PathBuf,
}

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Print identity, key, suite and state of this device.
    Show,
    /// Write the public identity records for other devices (`kw trust add`, `kw peer add`,
    /// `kw identity import`).
    Export {
        #[arg(long)]
        out: PathBuf,
        /// Another identity that is known here, instead of the device's own.
        #[arg(long)]
        identity_id: Option<String>,
    },
    /// Import newer records of an identity that is known here. It never gives trust.
    ///
    /// Exits with 1 if a record was refused; the others are stored all the same.
    Import {
        #[arg(long, required = true)]
        records: Vec<PathBuf>,
    },
    /// Replace the key of this device, or of an issuer directory, by a new one.
    ///
    /// Not for a key that others may know, and not after restoring an old copy of the
    /// database: both need `recover`.
    Rotate {
        /// Until when others accept what the old key signed (RFC 3339 UTC).
        #[arg(long)]
        accept_until: String,
        #[command(flatten)]
        change: KeyChangeArgs,
        /// Exported checkpoint of this device; refuse if the ledger here does not match it.
        #[arg(long = "checkpoint", conflicts_with = "issuer_dir")]
        checkpoints: Vec<PathBuf>,
    },
    /// Replace a lost, stolen or broken key with the recovery file.
    ///
    /// The old key is declared compromised for every device, for ever.
    Recover {
        #[command(flatten)]
        opened: OpenRecovery,
        #[command(flatten)]
        recovery: NewRecovery,
        /// Passphrase of the new recovery file. Without it the new file gets the same
        /// passphrase as the old one.
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
        /// `device-loss`, `key-compromise` or `algorithm-failure`.
        #[arg(long)]
        reason: String,
        /// Earlier key epoch that may be known to others too, repeatable.
        #[arg(long = "compromised-epoch")]
        compromised_epochs: Vec<u32>,
        /// Also replace the recovery key. The replaced one can still put the identity into
        /// CONFLICT or revoke it for ever, so if it was stolen, create a new identity instead.
        #[arg(long)]
        new_recovery_key: bool,
        #[command(flatten)]
        change: KeyChangeArgs,
        /// Exported checkpoint of this device; refuse if the ledger here does not match it.
        /// Leave it out after restoring an old copy.
        #[arg(long = "checkpoint", conflicts_with_all = ["issuer_dir", "new_device"])]
        checkpoints: Vec<PathBuf>,
        /// Create a new device in --data-dir for the identity. It starts without trust, stock
        /// and history, and with the built-in crypto policy: set restrictions of the old device
        /// again with `kw crypto-policy forbid`. If one of them forbids the suite of the old
        /// key, choose another with --suite.
        #[arg(long, conflicts_with = "issuer_dir")]
        new_device: bool,
        /// Name of the new device.
        #[arg(long, default_value = "koinod", requires = "new_device")]
        name: String,
        /// With --issuer-dir: file for the declaration of the new weave-record key
        /// (default: `<issuer-dir>.declaration-<epoch>.json`).
        #[arg(long, requires = "issuer_dir")]
        declaration_out: Option<PathBuf>,
        /// Confirm that the old key is given up for ever.
        #[arg(long, required = true)]
        confirm: bool,
    },
    /// End the use of an identity.
    ///
    /// `--authority operational` stops this device's identity with its own key; a later
    /// `recover` can resume it. `--authority recovery` ends the identity of a recovery file for
    /// ever; it also works without a device.
    Revoke {
        #[arg(long, value_parser = ["operational", "recovery"])]
        authority: String,
        /// `ceased`, `device-loss`, `key-compromise`, `algorithm-failure` or `other`.
        #[arg(long)]
        reason: String,
        /// File for the public records with the revocation. Give it to every other device.
        #[arg(long)]
        out: PathBuf,
        #[arg(long, required_if_eq("authority", "recovery"))]
        recovery_file: Option<PathBuf>,
        #[arg(long, requires = "recovery_file")]
        passphrase_file: Option<PathBuf>,
        /// Confirm: with `--authority recovery` nothing can undo it.
        #[arg(long, required = true)]
        confirm: bool,
    },
}

#[derive(Args)]
pub struct OpenRecovery {
    /// The newest recovery file of the identity.
    #[arg(long)]
    pub recovery_file: PathBuf,
    /// Its passphrase, in a file only you can read (0600). Without it the passphrase is asked
    /// for on the terminal.
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
pub struct KeyChangeArgs {
    /// Suite of the new key (default: as before).
    #[arg(long)]
    pub suite: Option<String>,
    /// Public records of this identity from another device, repeatable.
    #[arg(long)]
    pub records: Vec<PathBuf>,
    /// Change the keys of a capability issuer (`kw weave issuer init`) instead of the device.
    #[arg(long)]
    pub issuer_dir: Option<PathBuf>,
    /// Write the checkpoint signed by the new key to this file, to be kept elsewhere.
    #[arg(long, conflicts_with = "issuer_dir")]
    pub checkpoint_out: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum KeystoreCmd {
    /// Replace the key-encryption key. Nothing changes for other devices.
    #[command(visible_alias = "rotate")]
    RotateKek,
}

#[derive(Subcommand)]
pub enum CryptoPolicyCmd {
    /// Print what the policy of this device permits.
    Show,
    /// Restrict the policy of this device. It cannot be relaxed again.
    ///
    /// Forbidding the suite of the device's own key stops all its signatures until
    /// `kw identity recover` moves it to another suite. Checkpoints signed under a forbidden
    /// suite are NOT_VERIFIABLE from then on: if the ledger is to be checked against one later,
    /// move the device to another suite and export a fresh checkpoint first
    /// (`kw ledger checkpoint create`).
    #[command(visible_alias = "tighten")]
    Forbid {
        #[arg(long)]
        suite: String,
        /// Only for this purpose, for example `receipt-witness` (default: every purpose).
        #[arg(long)]
        purpose: Option<String>,
        /// Still verify accepted artifacts under it in audits, but accept nothing new.
        #[arg(long)]
        history_only: bool,
        /// Needed if afterwards no recovery is possible any more.
        #[arg(long)]
        give_up_recovery: bool,
        /// Confirm that this cannot be undone.
        #[arg(long, required = true)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
pub enum LedgerCmd {
    /// Signed statements of the length and last hash of the ledger.
    Checkpoint {
        #[command(subcommand)]
        cmd: CheckpointCmd,
    },
}

#[derive(Subcommand)]
pub enum CheckpointCmd {
    /// Sign a checkpoint and write it to a file, to be kept elsewhere than on this device.
    Create {
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare a checkpoint file with the ledger of this device.
    ///
    /// Exits with 0 only for MATCH, with 1 for MISMATCH (KW-4006), OTHER_LEDGER and
    /// NOT_VERIFIABLE. The last means that the signature cannot be judged here, because the
    /// identity or its key epoch is unknown (KW-1006), or the suite is unknown (KW-8001) or
    /// forbidden (KW-8002): the file then shows nothing about the ledger, good or bad.
    Verify {
        #[arg(long)]
        file: PathBuf,
    },
    /// Print the stored checkpoints, one JSON object per line.
    List,
}

/// What an issuer is trusted for.
#[derive(Args)]
pub struct IssuerTermsArgs {
    #[arg(long, default_value = "")]
    pub label: String,
    /// Accepted policy digest, repeatable (`sha256:<64 hex>`).
    #[arg(long = "policy-digest", required = true)]
    pub policy_digest: Vec<String>,
    /// Also accept capabilities whose source record has only a classical signature
    /// (`CLASSICAL_ONLY`), such as those derived from weave grants.
    #[arg(long)]
    pub accept_classical_provenance: bool,
    /// Also accept capabilities whose source is not established (`NOT_ESTABLISHED`), such as
    /// test capabilities.
    #[arg(long)]
    pub accept_unestablished_provenance: bool,
    #[arg(long)]
    pub valid_from: Option<String>,
    #[arg(long)]
    pub valid_until: Option<String>,
}

#[derive(Subcommand)]
pub enum TrustCmd {
    /// Pin an identity and trust it as an issuer. Compare the id with its owner first.
    Add {
        /// Full identity id (`kwi2-<64 hex>`), received over a channel you trust.
        #[arg(long)]
        identity_id: String,
        /// Its public records (`kw identity export`).
        #[arg(long)]
        records: PathBuf,
        #[command(flatten)]
        terms: IssuerTermsArgs,
    },
    /// Trust capabilities issued by this device's own identity.
    AddSelf {
        #[command(flatten)]
        terms: IssuerTermsArgs,
    },
    /// End the trust in an issuer, for ever.
    Revoke {
        #[arg(long)]
        identity_id: String,
        #[arg(long)]
        reason: String,
    },
    List,
}

#[derive(Subcommand)]
pub enum PeerCmd {
    /// Pin an identity and give it roles. Compare the id with its owner first.
    Add {
        /// Full identity id (`kwi2-<64 hex>`), received over a channel you trust.
        #[arg(long)]
        identity_id: String,
        /// Its public records (`kw identity export`).
        #[arg(long)]
        records: PathBuf,
        /// `executor` or `witness`, repeatable. Roles are chosen once.
        #[arg(long = "role", required = true)]
        roles: Vec<String>,
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Revoke one role, or without --role the peer, for ever.
    Revoke {
        #[arg(long)]
        identity_id: String,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        reason: String,
    },
    List,
}

#[derive(Subcommand)]
pub enum TimeCmd {
    /// Record a trusted time anchor (operator-supplied in v0.1).
    Anchor {
        /// RFC 3339 UTC instant, e.g. 2026-11-08T12:00:00Z.
        #[arg(long)]
        at: String,
        /// Uncertainty bound in seconds.
        #[arg(long, default_value_t = 0)]
        uncertainty: i64,
        #[arg(long, default_value = "operator")]
        source: String,
    },
    Show,
}

#[derive(Subcommand)]
pub enum StockCmd {
    Add {
        #[arg(long)]
        item_id: String,
        #[arg(long = "class")]
        resource_class: String,
        #[arg(long)]
        unit: String,
        #[arg(long)]
        quantity: u64,
    },
    List,
}

#[derive(Subcommand)]
pub enum CapabilityCmd {
    Import {
        #[arg(long)]
        file: PathBuf,
    },
    List,
    /// Judge quarantined capabilities and the authorization of every capability again.
    Recheck,
}

#[derive(Subcommand)]
pub enum DeliveryCmd {
    /// Reserve stock and produce an unsigned receipt draft for witnesses.
    Prepare {
        /// `sha256:` capability digest.
        #[arg(long)]
        capability: String,
        #[arg(long)]
        item: String,
        #[arg(long)]
        quantity: u64,
        /// `sha256:` digest of the delivery evidence (photo/log hash).
        #[arg(long)]
        evidence_digest: String,
        #[arg(long, default_value = "delivery-attestation")]
        evidence_kind: String,
        /// Identity id of a witness (a peer with that role), repeatable.
        #[arg(long = "witness")]
        witnesses: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify witness signatures, sign as executor, consume the reservation.
    Commit {
        #[arg(long)]
        proposal: PathBuf,
        /// Witness signature JSON file produced by `kw dev witness-sign`.
        #[arg(long = "witness-sig")]
        witness_sig: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Release the reservation of a proposal.
    Cancel {
        /// The file `kw delivery prepare` wrote.
        #[arg(long, required_unless_present = "proposal_id")]
        proposal: Option<PathBuf>,
        /// The id alone (`kw delivery list`), if there is no file.
        #[arg(long, conflicts_with = "proposal")]
        proposal_id: Option<String>,
    },
    List,
}

#[derive(Subcommand)]
pub enum ReceiptCmd {
    /// List the accepted receipts. An executor numbers its own receipts, so only the digest names
    /// one for certain.
    List,
    /// Export receipts with their capabilities and identity records as an offline bundle.
    Export {
        #[arg(long)]
        out: PathBuf,
        /// Only this receipt (`sha256:` digest), repeatable.
        #[arg(long = "receipt")]
        receipts: Vec<String>,
    },
    /// Import an offline bundle from another device.
    ///
    /// Exits with 1 if anything in it was refused, although the rest is stored. Records of
    /// identities that are not known here are skipped and are no error.
    ///
    /// A refused receipt that a known identity signed is kept as evidence: see `kw reconcile`.
    Import {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum BundleCmd {
    /// Fragment a bundle file into KW-003 frames (JSON array of hex frames).
    Frames {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 220)]
        frame_payload: usize,
    },
    /// Reassemble KW-003 frames into the original bundle file.
    Reassemble {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Encode a file as KWQ1 text lines (QR/NFC/sneakernet carrier).
    Qr {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 600)]
        chunk_size: usize,
    },
    /// Decode KWQ1 text lines back into a file.
    FromQr {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum DevCmd {
    /// Make a test-only identity: a directory with `identity.json` (public) and `kw.key` (0600).
    /// Its recovery key is thrown away.
    Identity {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "id-MLDSA87-ECDSA-P384-SHA512")]
        suite: String,
    },
    /// Issue a test KW-001 capability envelope with a test identity.
    IssueCapability {
        /// Directory made by `kw dev identity`.
        #[arg(long)]
        issuer: PathBuf,
        #[arg(long)]
        policy_digest: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "AW/TEST/ticket-1")]
        ticket_ref: String,
        #[arg(long, default_value_t = 10)]
        max_quantity: u64,
        #[arg(long, default_value_t = 1)]
        max_offline_uses: u32,
        #[arg(long, default_value_t = 0)]
        min_witnesses: u32,
        #[arg(long, default_value = "FOOD")]
        resource_class: String,
        #[arg(long, default_value = "RATION")]
        unit: String,
        /// RFC 3339 UTC. Default: now - 1h.
        #[arg(long)]
        not_before: Option<String>,
        /// RFC 3339 UTC. Default: now + 7 days.
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// Sign a prepared receipt draft as one witness.
    WitnessSign {
        /// Proposal JSON (`kw delivery prepare` output) or a receipt draft JSON.
        #[arg(long)]
        proposal: PathBuf,
        /// Directory made by `kw dev identity`.
        #[arg(long)]
        witness: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum Weave2Cmd {
    /// Your weave identities: who signs containers, and whom grants name.
    Identity {
        #[command(subcommand)]
        cmd: Weave2IdentityCmd,
    },
    /// Export the current device state as a `weave-record/2` container.
    Export {
        /// Identity directory made with `--use export`.
        #[arg(long)]
        identity: PathBuf,
        /// Directory or .zip path to create.
        #[arg(long)]
        out: PathBuf,
        /// Record scope: `ledger` (default) or `receipts`.
        #[arg(long, default_value = "ledger")]
        scope: String,
        /// Explicitly start a new manifest chain despite existing history.
        #[arg(long)]
        new_chain: bool,
        /// Test/limit hook: split into chained containers at this record count.
        #[arg(long, hide = true)]
        max_records: Option<usize>,
        /// Also carry the received grants that exported capabilities were derived from, with the
        /// identity logs and revocations that belong to them (stored original bytes). A receiver
        /// must then also trust their granters. Personal records are never carried.
        #[arg(long, requires = "policy")]
        carry_received: bool,
        /// With --carry-received: your `weave-policy/1` file. The container is judged with it
        /// before it is written.
        #[arg(long, requires = "carry_received")]
        policy: Option<PathBuf>,
    },
    /// Verify and store a received `weave-record/2` container (directory or .zip).
    ///
    /// Exit codes: 0 accepted, 1 rejected, 4 accepted fork.
    Import {
        /// Container directory or .zip file.
        input: PathBuf,
        /// `weave-policy/1` file: whom you trust. Its evaluation time is replaced by the clock.
        #[arg(long)]
        policy: PathBuf,
    },
    /// Judge a stored import again, now and with this policy.
    Verify {
        /// Import id printed by `kw weave2 import`.
        import_id: String,
        #[arg(long)]
        policy: PathBuf,
    },
    /// List the received grants.
    Grants {
        #[arg(long)]
        policy: PathBuf,
    },
    /// The operator's KW-001 capability issuer.
    Issuer {
        #[command(subcommand)]
        cmd: Weave2IssuerCmd,
    },
    /// Derive KW-001 capabilities from received grants.
    Grant {
        #[command(subcommand)]
        cmd: Weave2GrantCmd,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Weave2Use {
    /// Signs the containers of this device.
    Export,
    /// The grantee that grants for the capability issuer name.
    Issuer,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Weave2Reason {
    Planned,
    KeyCompromise,
    AlgorithmFailure,
}

#[derive(Args)]
pub struct Weave2RecoveryKey {
    /// Recovery file of the identity. Destroy it afterwards: its key must never sign again.
    #[arg(long)]
    pub recovery: PathBuf,
    /// Passphrase of the recovery files, in a file only you can read (0600). Without it the
    /// passphrase is asked for on the terminal.
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,
    /// The last log you have (`identity show --log-out`), if the directory is lost. Rotations
    /// that are in no log here are undone.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Confirm that the old keys are given up for ever.
    #[arg(long, required = true)]
    pub confirm: bool,
}

#[derive(Subcommand)]
pub enum Weave2IdentityCmd {
    /// Make a new identity in a new directory, with a recovery file.
    Init {
        /// Identity directory to create (0700).
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "use", value_enum)]
        used: Weave2Use,
        /// Recovery file to create (0600, never replaced). Keep it away from this machine.
        #[arg(long)]
        recovery_out: PathBuf,
        /// Passphrase of the recovery file, in a file only you can read (0600). Without it the
        /// passphrase is asked for on the terminal.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Show the id, the digests that others anchor, and the state.
    Show {
        dir: PathBuf,
        /// Also write the identity log to this file, for others and for a recovery.
        #[arg(long)]
        log_out: Option<PathBuf>,
    },
    /// Replace the keys. Needs `control.key` in the directory.
    Rotate {
        dir: PathBuf,
        /// The record or manifest key was exposed at this time (RFC 3339). What it signed needs
        /// evidence from before then. If the control key was exposed, use `recover`.
        #[arg(long)]
        compromised_since: Option<String>,
    },
    /// Replace all keys with the recovery key.
    Recover {
        /// The directory; made again if it is lost.
        dir: PathBuf,
        #[command(flatten)]
        key: Weave2RecoveryKey,
        /// New recovery file to create, under the same passphrase.
        #[arg(long)]
        recovery_out: PathBuf,
        #[arg(long, value_enum)]
        reason: Weave2Reason,
        /// Time of the compromise or failure (RFC 3339); for any reason but `planned`.
        #[arg(long)]
        since: Option<String>,
    },
    /// End the identity for good with the recovery key.
    End {
        dir: PathBuf,
        #[command(flatten)]
        key: Weave2RecoveryKey,
    },
}

#[derive(Subcommand)]
pub enum Weave2IssuerCmd {
    /// Create an issuer identity (KW-004) in a new directory and trust it on this device. Grants
    /// name a weave identity (`kw weave2 identity init --use issuer`), not this one.
    ///
    /// Change its keys later with `kw identity rotate|recover --issuer-dir`.
    Init {
        /// Issuer directory to create (0700).
        #[arg(long, required_unless_present = "adopt")]
        out: Option<PathBuf>,
        /// Register an existing issuer directory instead. Makes no keys.
        #[arg(long, conflicts_with_all = ["out", "recovery_out", "passphrase_file", "suite"])]
        adopt: Option<PathBuf>,
        #[arg(long)]
        label: String,
        /// Recovery file of the issuer to create (0600, never replaced).
        #[arg(long, required_unless_present = "adopt")]
        recovery_out: Option<PathBuf>,
        /// Passphrase of the recovery file, in a file only you can read (0600). Without it the
        /// passphrase is asked for on the terminal.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Signature suite of the issuer key (default: id-MLDSA87-ECDSA-P384-SHA512).
        #[arg(long)]
        suite: Option<String>,
        /// End of the issuer registration window (RFC 3339).
        #[arg(long)]
        valid_until: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum Weave2GrantCmd {
    /// Derive one KW-001 capability from a received grant and admit it like
    /// `kw capability import`.
    Derive {
        /// The grant's record digest (`sha384:<96 hex>`), as listed by `kw weave2 grants`.
        #[arg(long)]
        grant: String,
        /// Issuer directory (`kw weave2 issuer init`): signs the capability.
        #[arg(long)]
        issuer_dir: PathBuf,
        /// Identity directory made with `--use issuer`: the grantee of the grant.
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        /// KW-001 file to write.
        #[arg(long)]
        out: PathBuf,
    },
}
