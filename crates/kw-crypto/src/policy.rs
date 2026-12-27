// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `kw-crypto-policy/1`: which suite may be used for which purpose. Default deny.

use crate::error::{CryptoError, Result};
use crate::purpose::Purpose;
use crate::suite::Suite;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FORMAT: &str = "kw-crypto-policy/1";

/// The effect of a verification, not where the bytes come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Usage {
    /// Everything that is not one of the two below, also when bytes are read from the local
    /// store: import, re-evaluation, prepare, commit, an exported checkpoint.
    New,
    /// ONLY ledger replay, audit display or export of an accepted artifact, and reconciliation
    /// of accepted receipts. MUST NOT grant, restore or consume authority.
    History,
    /// ONLY identity records that are ancestors of a valid recovery-signed record. It ignores
    /// tightenings, but is refused for every purpose that does not sign identity records and for
    /// every pair that the built-in policy forbids.
    VouchedHistory,
}

/// Policy status, ordered from weakest to strongest permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Forbidden,
    HistoryOnly,
    Allowed,
    Preferred,
}

impl Status {
    pub const ALL: [Self; 4] = [
        Self::Preferred,
        Self::Allowed,
        Self::HistoryOnly,
        Self::Forbidden,
    ];

    pub const fn permits_signing(self) -> bool {
        matches!(self, Self::Preferred | Self::Allowed)
    }

    const fn permits_new(self) -> bool {
        matches!(self, Self::Preferred | Self::Allowed)
    }

    const fn permits_history(self) -> bool {
        !matches!(self, Self::Forbidden)
    }
}

/// One device-local restriction. `purpose: None` means every purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tightening {
    pub suite: Suite,
    /// `null` in JSON. The member is mandatory: a record that lost it must not turn into a
    /// restriction of every purpose.
    #[serde(deserialize_with = "Option::deserialize")]
    pub purpose: Option<Purpose>,
    pub status: Status,
}

impl Tightening {
    /// `kw crypto-policy forbid --suite S [--purpose P]`.
    pub const fn forbid(suite: Suite, purpose: Option<Purpose>) -> Self {
        Self {
            suite,
            purpose,
            status: Status::Forbidden,
        }
    }
}

/// The built-in policy plus the restrictions applied so far.
///
/// Replay starts from [`Policy::builtin`] and calls [`Policy::tighten`] for each tightening event
/// in ledger order, so an artifact is judged with the restrictions that preceded it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    lowered: BTreeMap<(Suite, Purpose), Status>,
}

/// A build MUST NOT set a pair to `Forbidden` that a released build could sign with; the lowest is
/// `HistoryOnly`. Before lowering anything here read "Retire a suite" in `README.md` of this crate.
const fn builtin_status(suite: Suite, purpose: Purpose) -> Status {
    match (suite, purpose) {
        (Suite::SlhDsaSha2_192s, Purpose::IdentityRecovery) => Status::Preferred,
        (Suite::SlhDsaSha2_192s, _) | (_, Purpose::IdentityRecovery) => Status::Forbidden,
        (Suite::MlDsa87EcdsaP384, _) => Status::Preferred,
        (Suite::MlDsa65Ed25519, _) => Status::Allowed,
    }
}

/// No release could ever sign with a pair that is forbidden built in, so no record can need it: in
/// particular, a lattice or curve key never acts as recovery root.
const fn permits_vouched_history(suite: Suite, purpose: Purpose) -> bool {
    purpose.signs_identity_records() && builtin_status(suite, purpose).permits_history()
}

impl Policy {
    pub fn builtin() -> Self {
        Self::default()
    }

    /// The built-in policy with a tightening set applied.
    pub fn with_tightenings<'a>(set: impl IntoIterator<Item = &'a Tightening>) -> Self {
        let mut policy = Self::builtin();
        for item in set {
            policy.tighten(item);
        }
        policy
    }

    /// Apply one restriction. A status is only ever lowered; a request that would raise it is
    /// ignored. Returns true if any status changed.
    pub fn tighten(&mut self, item: &Tightening) -> bool {
        let mut changed = false;
        for purpose in Purpose::ALL {
            if item.purpose.is_none_or(|only| only == purpose)
                && item.status < self.status(item.suite, purpose)
            {
                self.lowered.insert((item.suite, purpose), item.status);
                changed = true;
            }
        }
        changed
    }

    pub fn status(&self, suite: Suite, purpose: Purpose) -> Status {
        let builtin = builtin_status(suite, purpose);
        self.lowered
            .get(&(suite, purpose))
            .map_or(builtin, |lowered| builtin.min(*lowered))
    }

    /// `KW-8002` unless this suite may sign for this purpose.
    pub fn check_sign(&self, suite: Suite, purpose: Purpose) -> Result<()> {
        permitted(
            self.status(suite, purpose).permits_signing(),
            suite,
            purpose,
        )
    }

    /// `KW-8002` unless this suite may be verified for this purpose and usage.
    pub fn check_verify(&self, suite: Suite, purpose: Purpose, usage: Usage) -> Result<()> {
        let status = self.status(suite, purpose);
        let allowed = match usage {
            Usage::New => status.permits_new(),
            Usage::History => status.permits_history(),
            Usage::VouchedHistory => permits_vouched_history(suite, purpose),
        };
        permitted(allowed, suite, purpose)
    }

    /// The effective policy as pretty JSON with a trailing newline.
    /// `security/crypto-policy.json` is this output for [`Policy::builtin`].
    pub fn to_json(&self) -> String {
        let pairs = Suite::ALL.into_iter().flat_map(|suite| {
            Purpose::ALL
                .into_iter()
                .map(move |purpose| (suite, purpose))
        });
        let document = Document {
            format: FORMAT,
            default: Status::Forbidden,
            suites: Suite::ALL.map(|suite| SuiteRow {
                id: suite,
                public_key_bytes: suite.public_key_len(),
                secret_key_bytes: suite.secret_key_len(),
                signature_bytes_min: *suite.signature_len().start(),
                signature_bytes_max: *suite.signature_len().end(),
            }),
            purposes: Purpose::ALL.map(|purpose| PurposeRow {
                name: purpose,
                context: purpose.context(),
            }),
            statuses: Status::ALL.map(|status| StatusRow {
                status,
                sign: status.permits_signing(),
                verify_new: status.permits_new(),
                verify_history: status.permits_history(),
            }),
            entries: pairs
                .map(|(suite, purpose)| EntryRow {
                    suite,
                    purpose,
                    status: self.status(suite, purpose),
                    verify_vouched_history: permits_vouched_history(suite, purpose),
                })
                .collect(),
            reserved: Reserved {
                key_establishment: "Not implemented. A future mechanism MUST start with a \
                                    standardized hybrid KEM.",
            },
        };
        let mut text = serde_json::to_string_pretty(&document)
            .expect("a document of strings and integers always serializes");
        text.push('\n');
        text
    }
}

fn permitted(allowed: bool, suite: Suite, purpose: Purpose) -> Result<()> {
    if allowed {
        Ok(())
    } else {
        Err(CryptoError::NotPermitted { suite, purpose })
    }
}

#[derive(Serialize)]
struct Document {
    format: &'static str,
    default: Status,
    suites: [SuiteRow; 3],
    purposes: [PurposeRow; 8],
    statuses: [StatusRow; 4],
    entries: Vec<EntryRow>,
    reserved: Reserved,
}

#[derive(Serialize)]
struct SuiteRow {
    id: Suite,
    public_key_bytes: usize,
    secret_key_bytes: usize,
    signature_bytes_min: usize,
    signature_bytes_max: usize,
}

#[derive(Serialize)]
struct PurposeRow {
    name: Purpose,
    context: &'static str,
}

#[derive(Serialize)]
struct StatusRow {
    status: Status,
    sign: bool,
    verify_new: bool,
    verify_history: bool,
}

/// `verify_vouched_history` stands here because it depends on the pair, not on the status.
#[derive(Serialize)]
struct EntryRow {
    suite: Suite,
    purpose: Purpose,
    status: Status,
    verify_vouched_history: bool,
}

#[derive(Serialize)]
struct Reserved {
    key_establishment: &'static str,
}
