// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::process::Command;

#[test]
fn version_reports_license_and_source() {
    let output = Command::new(env!("CARGO_BIN_EXE_koinod"))
        .arg("--version")
        .output()
        .expect("run koinod --version");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("koinod 0.1.0"), "{text}");
    assert!(text.contains("AGPL-3.0-or-later"), "{text}");
    assert!(
        text.contains("github.com/haeliotang/koinoweave/tree/"),
        "{text}"
    );
}

#[test]
fn help_reports_license_and_source() {
    let output = Command::new(env!("CARGO_BIN_EXE_koinod"))
        .arg("--help")
        .output()
        .expect("run koinod --help");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("AGPL-3.0-or-later"), "{text}");
    assert!(
        text.contains("github.com/haeliotang/koinoweave/tree/"),
        "{text}"
    );
}
