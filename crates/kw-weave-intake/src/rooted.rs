// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every signer of an accepted container leads back to a declared key (ADR 0013).
//!
//! A valid `weave.key.rotated` record supplies key material without declaring a key, and H1 judges
//! records signed with that material `valid`. Two fresh keys and a rotation between them are
//! therefore enough for a `valid` container that no trusted key ever signed. Derivation counts
//! what accepted imports attest (checks 11 to 13) without looking at who signed it, so such a
//! container could stop any grant. Import therefore asks for more than H1 `valid`:
//!
//! - every key that signed a record or the manifest is declared in the container or in the keyset,
//!   or is linked to such a key by rotations of the container (both keys sign a rotation, so the
//!   declared key vouches for the other one, whichever is the older);
//! - a key known only through rotations acts in the class of the declared keys it is linked to: H1
//!   knows no class for it and takes the one it claims.

use crate::keyset::{self, KeyFile};
use hyphaweave_verify::{Report, Verdict, json, limits, value::Object};
use std::collections::{BTreeMap, BTreeSet};

const KIND_KEY_ROTATED: &str = "weave.key.rotated";
/// The state H1 reports for a signature of an unknown algorithm; it counts for nothing.
const SIG_IGNORED: &str = "ignored";

/// Check a container that H1 judges `valid`, or would once its own root declarations are trusted.
/// `manifest_sigs` is `signatures/manifest.sig.json`. The error is the reason for a refusal.
pub fn check(
    report: &Report,
    keyset: &[KeyFile],
    manifest_sigs: Option<&[u8]>,
    read_record: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Result<(), String> {
    // Key id -> the classes it may act in. Several only if H1 let keys of two classes be linked.
    let mut classes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut rotations: Vec<(String, String)> = Vec::new();
    let mut declare = |bytes: &[u8]| {
        if let Some(key) = keyset::declared(bytes) {
            classes
                .entry(key.key_id.clone())
                .or_default()
                .insert(key.key_type);
            declared.insert(key.key_id);
        }
    };
    for (_, bytes) in keyset {
        declare(bytes);
    }

    let mut actors: Vec<(&str, Option<Object>)> = Vec::new();
    for record in &report.records {
        let digest = record.digest.as_deref().ok_or("a record has no digest")?;
        let bytes = read_record(digest).ok_or_else(|| format!("{digest}: unreadable"))?;
        let object = parse(&bytes, limits::MAX_RECORD_BYTES)
            .ok_or_else(|| format!("{digest}: does not parse"))?;
        if matches!(record.verdict, Verdict::Valid | Verdict::Unverifiable) {
            match record.kind.as_deref() {
                Some(kw_bridge_weave::KIND_KEY_DECLARED) => declare(canonical(&bytes)),
                Some(KIND_KEY_ROTATED) => {
                    let body = object.get_object("body");
                    let key = |name| body.and_then(|body| body.get_str(name)).map(str::to_owned);
                    if let (Some(old), Some(new)) = (key("old_key"), key("new_key")) {
                        rotations.push((old, new));
                    }
                }
                _ => {}
            }
        }
        actors.push((digest, object.get_object("actor").cloned()));
    }
    spread(&mut classes, &rotations);

    for (record, (digest, actor)) in report.records.iter().zip(&actors) {
        for sig in record.sigs.iter().filter(|sig| sig.state != SIG_IGNORED) {
            let Some(allowed) = classes.get(&sig.key) else {
                return Err(unrooted(&sig.key, digest));
            };
            let claims = actor
                .as_ref()
                .filter(|actor| actor.get_str("key") == Some(sig.key.as_str()))
                .map(|actor| actor.get_str("type").unwrap_or(""));
            if let Some(claimed) = claims
                && !declared.contains(&sig.key)
                && !allowed.iter().all(|class| class == claimed)
            {
                return Err(format!(
                    "{digest}: {} acts as `{claimed}`, but is linked by rotation to a key declared as `{}`",
                    sig.key,
                    allowed.iter().cloned().collect::<Vec<_>>().join("`, `")
                ));
            }
        }
    }

    let signers = manifest_sigs
        .and_then(manifest_signers)
        .filter(|signers| !signers.is_empty())
        .ok_or("the signers of the manifest cannot be read")?;
    match signers.iter().find(|key| !classes.contains_key(*key)) {
        Some(key) => Err(unrooted(key, "the manifest")),
        None => Ok(()),
    }
}

fn unrooted(key: &str, what: &str) -> String {
    format!("{what} is signed by {key}, which no declaration covers, directly or through rotations")
}

/// Give both keys of each rotation the classes of the other, until nothing changes.
fn spread(classes: &mut BTreeMap<String, BTreeSet<String>>, rotations: &[(String, String)]) {
    let mut links: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (old, new) in rotations {
        links.entry(old).or_default().push(new);
        links.entry(new).or_default().push(old);
    }
    let mut todo: Vec<(String, String)> = classes
        .iter()
        .flat_map(|(key, of)| of.iter().map(|class| (key.clone(), class.clone())))
        .collect();
    while let Some((key, class)) = todo.pop() {
        for next in links.get(key.as_str()).into_iter().flatten() {
            if classes
                .entry((*next).to_owned())
                .or_default()
                .insert(class.clone())
            {
                todo.push(((*next).to_owned(), class.clone()));
            }
        }
    }
}

fn canonical(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

fn parse(bytes: &[u8], cap: usize) -> Option<Object> {
    json::parse_canonical_object(canonical(bytes), cap).ok()
}

/// The keys of all `ed25519` entries: H1 ignores other algorithms and judged these valid.
fn manifest_signers(bytes: &[u8]) -> Option<Vec<String>> {
    let file = parse(bytes, limits::MAX_SIGFILE_BYTES)?;
    file.get_array("signatures")?
        .iter()
        .map(|entry| {
            let entry = entry.as_object()?;
            Some((entry.get_str("alg")?, entry.get_str("key")?))
        })
        .collect::<Option<Vec<_>>>()
        .map(|entries| {
            entries
                .into_iter()
                .filter(|(alg, _)| *alg == "ed25519")
                .map(|(_, key)| key.to_owned())
                .collect()
        })
}
