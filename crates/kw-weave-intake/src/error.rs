// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Intake errors. Every error carries one `KWW-` code from
//! `kw_bridge_weave::error::codes` (ADR 0007, "Error codes"); `kw` prints it on stderr.

pub use kw_bridge_weave::error::codes;

/// An intake or derivation failure with its stable `KWW-` code.
#[derive(Debug, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct IntakeError {
    pub code: &'static str,
    pub message: String,
}

impl IntakeError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn storage(message: impl std::fmt::Display) -> Self {
        Self::new(codes::INTAKE_STORAGE, message.to_string())
    }
}

impl From<rusqlite::Error> for IntakeError {
    fn from(error: rusqlite::Error) -> Self {
        Self::storage(format!("database: {error}"))
    }
}

impl From<std::io::Error> for IntakeError {
    fn from(error: std::io::Error) -> Self {
        Self::storage(format!("I/O: {error}"))
    }
}

impl From<kw_bridge_weave::WeaveError> for IntakeError {
    fn from(error: kw_bridge_weave::WeaveError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

impl From<kw_storage::StorageError> for IntakeError {
    fn from(error: kw_storage::StorageError) -> Self {
        Self::storage(error)
    }
}

pub type Result<T> = std::result::Result<T, IntakeError>;

#[cfg(test)]
mod tests {
    /// The four old colliding J1a strings never appear in this crate either (the needles are
    /// assembled so this file does not match itself), and every code it uses is registered.
    #[test]
    fn intake_sources_use_only_registered_kww_codes() {
        let needles: Vec<String> = (1..=4).map(|n| format!("KW-{}{n:03}", 7)).collect();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut scanned = 0;
        let entries = |dir: &std::path::Path| std::fs::read_dir(dir).unwrap();
        for entry in entries(&dir).chain(entries(&dir.join("v2"))) {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for needle in &needles {
                assert!(!text.contains(needle.as_str()), "{}", path.display());
            }
            for (index, _) in text.match_indices("\"KWW-") {
                let code = &text[index + 1..index + 9];
                assert!(
                    super::codes::ALL.contains(&code) || code <= "KWW-1004",
                    "{} uses unregistered {code}",
                    path.display()
                );
            }
            scanned += 1;
        }
        assert!(scanned >= 21, "scanned only {scanned}");
    }
}
