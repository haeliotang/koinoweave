// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Capture the source revision for the AGPL §13 "Source" notice printed by
//! `koinod --version` and `--help`. The URL is overridable at build time with
//! `KOINOWEAVE_SOURCE_URL`; the default points at this repository and commit.

fn main() {
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/refs/heads");
    println!("cargo:rerun-if-changed=../../.git/packed-refs");
    println!("cargo:rerun-if-env-changed=KOINOWEAVE_SOURCE_URL");
    let revision = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "main".to_owned());
    println!("cargo:rustc-env=KOINOWEAVE_SOURCE_REV={revision}");
}
