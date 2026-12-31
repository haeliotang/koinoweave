// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Write interop samples signed by this crate, for the independent validator:
//!
//! ```sh
//! cargo run -p kw-contract --example write_interop_samples -- DIR
//! ```
//!
//! DIR gets the layout of `fixtures/contract-0.2/README.md` without `vectors.json`. The keys are
//! made for this run and are not written anywhere.

#[path = "../tests/support/samples.rs"]
mod samples;
#[path = "../tests/support/mod.rs"]
mod support;

fn main() -> std::io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(directory), None) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: write_interop_samples DIR");
        std::process::exit(2);
    };
    samples::write(&support::World::create(), directory.as_ref())
}
