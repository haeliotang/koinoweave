// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Minimal probe for the C ABI used by the CLI/FFI equivalence test.
//!
//! Usage: ffi_probe <device-dir> '<json request>'
//!        ffi_probe <device-dir> @<request-file>   (raw bytes, for invalid UTF-8 tests)

use kw_ffi::{kw_ffi_close, kw_ffi_command, kw_ffi_free, kw_ffi_last_error, kw_ffi_open};
use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: ffi_probe <device-dir> '<json request>' | @<file>");
        exit(2);
    }
    let data_dir = args[1].as_bytes();
    let request = if let Some(path) = args[2].strip_prefix('@') {
        match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("cannot read request file: {error}");
                exit(2);
            }
        }
    } else {
        args[2].as_bytes().to_vec()
    };

    unsafe {
        let handle = kw_ffi_open(data_dir.as_ptr(), data_dir.len());
        if handle.is_null() {
            let mut len = 0usize;
            let ptr = kw_ffi_last_error(&mut len);
            if ptr.is_null() {
                eprintln!("open failed (no error buffer)");
                exit(1);
            }
            let bytes = std::slice::from_raw_parts(ptr, len);
            println!("{}", String::from_utf8_lossy(bytes));
            kw_ffi_free(ptr, len);
            exit(1);
        }
        let mut len = 0usize;
        let ptr = kw_ffi_command(handle, request.as_ptr(), request.len(), &mut len);
        if ptr.is_null() {
            eprintln!("command returned null");
            kw_ffi_close(handle);
            exit(1);
        }
        let bytes = std::slice::from_raw_parts(ptr, len);
        println!("{}", String::from_utf8_lossy(bytes));
        kw_ffi_free(ptr, len);
        kw_ffi_close(handle);
    }
}
