// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Questions to the external verifier of `weave-record/2`, and the operator's policy.

use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use hyphaweave_verify_2::ContainerInput;
use hyphaweave_verify_2::v2::{self, limits, report::Report};
use kw_bridge_weave::wr;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

const APPROVED: &str = "approved";

fn refused(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::POLICY_REFUSED, message.to_string())
}

/// A `weave-policy/1` object that the verifier accepts.
#[derive(Clone, Debug)]
pub struct Policy {
    value: Value,
    /// The instant that the operator wrote into the file.
    written_for: Option<String>,
}

impl Policy {
    /// The operator's file (`KWW-2019`). Its `evaluation_time` is replaced by the clock of the
    /// device in every question, unless it is later: an instant left in the past would switch
    /// cutoffs off.
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = fsio::read_regular(path, limits::MAX_POLICY_BYTES as u64)
            .map_err(|e| refused(e.message))?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        // The verifier's reader is the strict one; after it the file has one meaning.
        v2::Options::new(bytes, None).map_err(refused)?;
        let value: Value = serde_json::from_slice(bytes).map_err(refused)?;
        let written_for = value["evaluation_time"].as_str().map(str::to_owned);
        Ok(Self { value, written_for })
    }

    /// Trust in one identity, for judging what this device wrote itself.
    pub fn for_own(identity: &str, inception: &str) -> Self {
        let approved = json!({"cutoff": null, "state": APPROVED});
        Self {
            value: json!({
                "format": "weave-policy/1",
                "version": 1,
                "evaluation_time": null,
                "suites": {"mldsa65-ed25519-sha512": approved, "slhdsa-sha2-192s": approved},
                "digest_cutoff": null,
                "anchors": [{"head": null, "identity": identity, "inception": inception}],
                "tsa": [],
            }),
            written_for: None,
        }
    }

    /// This policy and trust in `identity`, if it does not speak about it yet.
    pub fn with_own(mut self, identity: &str, inception: &str) -> Self {
        if let Some(anchors) = self.value["anchors"].as_array_mut()
            && !anchors.iter().any(|anchor| anchor["identity"] == identity)
        {
            anchors.push(json!({"head": null, "identity": identity, "inception": inception}));
            anchors.sort_by(|a, b| a["identity"].as_str().cmp(&b["identity"].as_str()));
        }
        self
    }

    /// The verifier's options at `at_millis`. `context` has complete record files.
    pub fn at(&self, at_millis: i64, context: &[Vec<u8>]) -> Result<Judge> {
        let clock = ts(at_millis)?;
        // The format compares instants as text, too (section 2.1).
        let at = match &self.written_for {
            Some(written) if *written > clock => written.clone(),
            _ => clock,
        };
        let mut value = self.value.clone();
        value["evaluation_time"] = at.into();
        let bytes = wr::canonical(&value)?.into_bytes();
        let context = (!context.is_empty()).then_some(context);
        Ok(Judge(v2::Options::new(&bytes, context).map_err(refused)?))
    }
}

/// Unix milliseconds in the form of the format.
pub fn ts(millis: i64) -> Result<String> {
    let whole = wr::ts_from_unix(millis.div_euclid(1000))?;
    let (seconds, _) = whole
        .split_once('.')
        .ok_or_else(|| IntakeError::storage("timestamp without a fraction"))?;
    Ok(format!("{seconds}.{:03}Z", millis.rem_euclid(1000)))
}

/// One policy, one instant and one set of context records.
pub struct Judge(v2::Options);

/// What the verifier said.
#[derive(Clone, Debug)]
pub struct Verdict {
    /// Every checked object is valid (or erased).
    pub accepted: bool,
    pub name: String,
    pub report: Value,
    pub bytes: Vec<u8>,
}

impl Verdict {
    fn of(report: &Report) -> Result<Self> {
        let bytes = report.to_bytes();
        Ok(Self {
            accepted: report.verdict().is_success(),
            name: report.verdict().name().to_owned(),
            report: serde_json::from_slice(&bytes).map_err(IntakeError::storage)?,
            bytes,
        })
    }

    /// The entry of a record of the target.
    pub fn record(&self, digest: &str) -> Option<&Value> {
        let records = self.report["records"].as_array()?;
        records.iter().find(|record| record["digest"] == digest)
    }

    /// The verdict with every error code in the report, for a message.
    pub fn summary(&self) -> String {
        let mut codes = std::collections::BTreeSet::new();
        let mut add = |value: &Value| {
            codes.extend(value.as_str().map(str::to_owned));
        };
        for code in self.report["container"]["errors"]
            .as_array()
            .into_iter()
            .flatten()
        {
            add(code);
        }
        for part in ["records", "identities"] {
            for entry in self.report[part].as_array().into_iter().flatten() {
                add(&entry["error"]);
            }
        }
        let codes: Vec<String> = codes.into_iter().collect();
        if codes.is_empty() {
            self.name.clone()
        } else {
            format!("{} ({})", self.name, codes.join(", "))
        }
    }
}

impl Judge {
    pub fn record(&self, bytes: &[u8]) -> Result<Verdict> {
        Verdict::of(&v2::verify_record(bytes, &self.0))
    }

    pub fn container(&self, input: &ContainerInput) -> Result<Verdict> {
        let report = v2::verify_container(input, &self.0)
            .map_err(|e| IntakeError::new(codes::IMPORT_USAGE, format!("verifier: {e}")))?;
        Verdict::of(&report)
    }

    /// For [`kw_bridge_weave::v2::Publisher::judge`].
    pub fn files(&self, files: &BTreeMap<String, Vec<u8>>) -> std::result::Result<(), String> {
        let verdict = self
            .container(&ContainerInput::Files(files.clone()))
            .map_err(|e| e.message)?;
        if verdict.accepted {
            Ok(())
        } else {
            Err(verdict.summary())
        }
    }
}

/// The digest of a record file, if the verifier can read it as a record.
pub fn record_digest(bytes: &[u8]) -> Option<String> {
    let parsed = v2::record::parse(bytes);
    parsed.content.ok()?;
    Some(parsed.heading?.digest)
}
