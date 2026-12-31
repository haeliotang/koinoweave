// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The import decision (J1b F5, K1) and the pending-trust test (ADR 0007).
//!
//! - H1 `valid` → accept. Nothing else is ever accepted: import ⊆ H1 valid.
//!   Import then asks for covered signers as well ([`crate::rooted`], ADR 0013).
//! - H1 `invalid` → reject.
//! - H1 `unverifiable` → pending only when all four conditions hold, otherwise reject:
//!   1. `container.errors` is empty and no record is `invalid`;
//!   2. every non-valid record is `unverifiable` with errors ⊆ {`E_KEY_UNTRUSTED`,
//!      `E_KEY_UNKNOWN`}, and every `E_KEY_UNKNOWN` comes with `N_KEY_UNDECLARED`;
//!   3. adding the container's own human / organization `weave.key.declared` records that
//!      reported `E_KEY_UNTRUSTED` to the keyset (as files `sim-<digest hex>.json`, sorted with
//!      the keyset by file name, never written anywhere) and verifying again with the same
//!      `previous` gives `valid`;
//!   4. the same `previous` as the import is used; a missing predecessor was already refused.
//!
//! Pending is not acceptance: promotion re-verifies with the real keyset and accepts only
//! `valid`.

use crate::keyset::{self, KeyFile};
use hyphaweave_verify::error_codes::{e, n};
use hyphaweave_verify::{ContainerInput, Report, Verdict};

/// One declaration the pending-trust test added to the simulated keyset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedKey {
    pub record_digest: String,
    pub key_id: String,
    pub key_type: String,
}

/// Outcome of the decision function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Pending(Vec<SimulatedKey>),
    Reject { code: &'static str, reason: String },
}

fn reject(code: &'static str, reason: impl Into<String>) -> Decision {
    Decision::Reject {
        code,
        reason: reason.into(),
    }
}

/// Conditions 1 and 2: the pre-screen. Returns the reason it fails.
pub fn prescreen(report: &Report) -> Result<(), String> {
    let container = report.container.as_ref().ok_or("no container report")?;
    if !container.errors.is_empty() {
        return Err(format!("container errors {}", container.errors.join(",")));
    }
    for record in &report.records {
        match record.verdict {
            Verdict::Valid => {}
            Verdict::Unverifiable => {
                for code in &record.errors {
                    if *code != e::KEY_UNTRUSTED && *code != e::KEY_UNKNOWN {
                        return Err(format!("record error {code}"));
                    }
                }
                if record.errors.contains(&e::KEY_UNKNOWN)
                    && !record.notices.contains(&n::KEY_UNDECLARED)
                {
                    return Err("E_KEY_UNKNOWN without N_KEY_UNDECLARED".to_owned());
                }
                if record.errors.is_empty() {
                    return Err("unverifiable record without a key error".to_owned());
                }
            }
            other => return Err(format!("record verdict {}", other.as_str())),
        }
    }
    Ok(())
}

/// The declarations condition 3 adds: `weave.key.declared` records of class human or
/// organization that reported `E_KEY_UNTRUSTED`, with their stored bytes.
pub fn simulated_keys(
    report: &Report,
    read_record: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Vec<(SimulatedKey, Vec<u8>)> {
    let mut out = Vec::new();
    for record in &report.records {
        if record.kind.as_deref() != Some("weave.key.declared")
            || !record.errors.contains(&e::KEY_UNTRUSTED)
        {
            continue;
        }
        let Some(digest) = record.digest.as_deref() else {
            continue;
        };
        let Some(bytes) = read_record(digest) else {
            continue;
        };
        let Some(declared) = keyset::declared(&bytes) else {
            continue;
        };
        if declared.key_type != "human" && declared.key_type != "organization" {
            continue;
        }
        out.push((
            SimulatedKey {
                record_digest: digest.to_owned(),
                key_id: declared.key_id,
                key_type: declared.key_type,
            },
            bytes,
        ));
    }
    out.sort_by(|a, b| a.0.record_digest.cmp(&b.0.record_digest));
    out.dedup_by(|a, b| a.0.record_digest == b.0.record_digest);
    out
}

/// The simulated keyset of condition 3: the keyset plus `sim-<hex>.json` files, sorted by name.
pub fn simulated_keyset(keyset: &[KeyFile], added: &[(SimulatedKey, Vec<u8>)]) -> Vec<KeyFile> {
    let mut files = keyset.to_vec();
    for (key, bytes) in added {
        let hex = crate::digest_hex(&key.record_digest).unwrap_or("x");
        files.push((format!("sim-{hex}.json"), bytes.clone()));
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    files
}

/// Decide what to do with a container H1 has judged under `keyset` and `previous`.
pub fn decide(
    report: &Report,
    input: &ContainerInput,
    keyset: &[KeyFile],
    previous: Option<&ContainerInput>,
    read_record: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Decision {
    decide_with(
        report,
        input,
        keyset,
        &keyset::options(keyset, previous.cloned()),
        read_record,
    )
}

/// [`decide`] for a report H1 produced under `options` (the keyset of `options` is `keyset`).
/// The simulated re-verification keeps every other option (`previous`, TSA trust) unchanged.
/// `kw` itself never has TSA trust anchors; the vector runner (G5a) passes the case's own.
pub fn decide_with(
    report: &Report,
    input: &ContainerInput,
    keyset: &[KeyFile],
    options: &hyphaweave_verify::VerifyOptions,
    read_record: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Decision {
    use crate::error::codes;
    match report.verdict {
        Verdict::Valid => return Decision::Accept,
        Verdict::Invalid => {
            return reject(
                codes::IMPORT_INVALID,
                format!("H1 verdict invalid ({})", error_summary(report)),
            );
        }
        Verdict::Unverifiable => {}
        Verdict::Erased => return reject(codes::IMPORT_UNVERIFIABLE, "H1 verdict erased"),
    }
    if let Err(reason) = prescreen(report) {
        return reject(
            codes::IMPORT_UNVERIFIABLE,
            format!("unverifiable and not eligible for pending trust: {reason}"),
        );
    }
    let added = simulated_keys(report, read_record);
    if added.is_empty() {
        return reject(
            codes::IMPORT_UNVERIFIABLE,
            "unverifiable and the container carries no untrusted human or organization root declaration",
        );
    }
    let simulated = simulated_keyset(keyset, &added);
    let mut again_options = options.clone();
    again_options.keyset = simulated.into_iter().map(|(_, bytes)| bytes).collect();
    again_options.keyset_supplied = true;
    match hyphaweave_verify::verify_container(input.clone(), &again_options) {
        Ok(again) if again.verdict == Verdict::Valid => {
            Decision::Pending(added.into_iter().map(|(key, _)| key).collect())
        }
        Ok(again) => reject(
            codes::IMPORT_UNVERIFIABLE,
            format!(
                "not eligible for pending trust: with its own root declarations trusted it is still {}",
                again.verdict.as_str()
            ),
        ),
        Err(error) => reject(
            codes::IMPORT_UNVERIFIABLE,
            format!("not eligible for pending trust: simulated keyset is a usage error ({error})"),
        ),
    }
}

/// Container and record error codes of a report, for messages.
pub fn error_summary(report: &Report) -> String {
    let mut codes: Vec<&str> = Vec::new();
    if let Some(container) = &report.container {
        codes.extend(container.errors.iter().copied());
    }
    for record in &report.records {
        codes.extend(record.errors.iter().copied());
    }
    codes.sort_unstable();
    codes.dedup();
    if codes.is_empty() {
        "no error codes".to_owned()
    } else {
        codes.join(",")
    }
}
