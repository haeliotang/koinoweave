// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Prints JSON with sizes, latency (median, p95) and peak memory per suite.
//!
//! Usage: `cargo run -p kw-crypto --example measure [-- ITERATIONS]`
//!
//! Each suite runs in its own process, because the peak resident set size is a property of a
//! whole process. SLH-DSA uses a tenth of the iterations.

use kw_crypto::{Policy, Purpose, SecretKey, Suite, Usage, sign, verify};
use serde_json::{Value, json};
use std::time::Instant;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, suite, iterations] = arguments.as_slice()
        && flag == "--child"
    {
        let suite = Suite::from_id(suite).expect("suite id");
        println!(
            "{}",
            measure(suite, iterations.parse().expect("iterations"))
        );
        return;
    }
    let iterations: usize = arguments.first().map_or(200, |text| {
        text.parse().expect("usage: measure [ITERATIONS]")
    });
    let program = std::env::current_exe().expect("own path");
    let run = |suite: Suite| -> Value {
        let count = if suite == Suite::SlhDsaSha2_192s {
            iterations / 10
        } else {
            iterations
        };
        let output = std::process::Command::new(&program)
            .args(["--child", suite.id(), &count.max(1).to_string()])
            .output()
            .expect("child process");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("child output")
    };
    let report = json!({
        "format": "kw-crypto-measure/1",
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "debug_assertions": cfg!(debug_assertions),
        "suites": Suite::ALL.map(run),
    });
    println!("{}", serde_json::to_string_pretty(&report).expect("json"));
}

fn measure(suite: Suite, iterations: usize) -> Value {
    let policy = Policy::builtin();
    let purpose = match suite {
        Suite::SlhDsaSha2_192s => Purpose::IdentityRecovery,
        _ => Purpose::ReceiptExecute,
    };
    let message = [0x5a; 1024];
    let baseline = peak_rss_bytes();
    let mut times = [Vec::new(), Vec::new(), Vec::new()];
    let mut lengths = Vec::new();
    for _ in 0..iterations {
        let start = Instant::now();
        let key = SecretKey::generate(suite).expect("generate");
        times[0].push(start.elapsed().as_nanos());
        let start = Instant::now();
        let signature = sign(&key, purpose, &message, &policy).expect("sign");
        times[1].push(start.elapsed().as_nanos());
        let start = Instant::now();
        verify(
            key.public_key(),
            purpose,
            &message,
            &signature,
            &policy,
            Usage::New,
        )
        .expect("verify");
        times[2].push(start.elapsed().as_nanos());
        lengths.push(signature.len());
    }
    let [keygen, sign, verify] = times.map(summary);
    json!({
        "suite": suite,
        "iterations": iterations,
        "message_bytes": message.len(),
        "public_key_bytes": suite.public_key_len(),
        "secret_key_bytes": suite.secret_key_len(),
        "signature_bytes_observed": {"min": lengths.iter().min(), "max": lengths.iter().max()},
        "keygen_us": keygen,
        "sign_us": sign,
        "verify_us": verify,
        "peak_rss_bytes": peak_rss_bytes(),
        "peak_rss_before_bytes": baseline,
    })
}

/// Nearest-rank percentiles in microseconds.
fn summary(mut nanoseconds: Vec<u128>) -> Value {
    nanoseconds.sort_unstable();
    let rank = |percent: usize| {
        let index = (nanoseconds.len() * percent).div_ceil(100).max(1) - 1;
        nanoseconds[index] as f64 / 1000.0
    };
    json!({"median": rank(50), "p95": rank(95)})
}

fn peak_rss_bytes() -> u64 {
    // SAFETY: getrusage writes one rusage structure; all-zero is a valid value for it.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    // Apple systems report bytes, the others KiB.
    let unit = if cfg!(target_vendor = "apple") {
        1
    } else {
        1024
    };
    usage.ru_maxrss as u64 * unit
}
