// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The walkthrough in the README is what a new operator types first. It must work as printed.

use std::process::Command;

#[test]
fn the_walkthrough_runs_as_printed() {
    let readme = include_str!("../../../README.md");
    let (_, section) = readme.split_once("## Manual offline walkthrough").unwrap();
    let (_, block) = section.split_once("```bash\n").unwrap();
    let (script, _) = block.split_once("```").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new("bash")
        .args(["-euo", "pipefail", "-c", script])
        .current_dir(tmp.path())
        .env("KW", env!("CARGO_BIN_EXE_kw"))
        .env("TMPDIR", tmp.path())
        .env_remove("KW_DATA_DIR")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    for line in ["witnesses: 1/1 verified", "projections_match: true"] {
        assert!(stdout.contains(line), "no `{line}` in {stdout}");
    }
}
