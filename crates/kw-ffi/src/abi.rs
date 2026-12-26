// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! C ABI for the read-only T02 surface.
//!
//! # Ownership rules
//!
//! - `kw_ffi_open` returns an opaque handle or NULL. On NULL, call
//!   `kw_ffi_last_error` for an allocated JSON error buffer (free it with
//!   `kw_ffi_free`).
//! - `kw_ffi_command` returns an allocated UTF-8 JSON buffer and writes its
//!   length to `out_len`. The caller must call `kw_ffi_free(ptr, len)` exactly
//!   once. Passing an incorrect length or freeing twice is undefined behaviour
//!   in the caller.
//! - `kw_ffi_last_error` returns an allocated buffer with the same ownership
//!   rules. The returned error is cleared when taken.
//! - `kw_ffi_version` returns a static NUL-terminated string that must not be
//!   freed and is valid for the process lifetime.
//!
//! # Threading and panic containment
//!
//! A handle wraps the single-threaded kernel and is **not** thread-safe; callers
//! must serialize access. All extern entry points catch Rust panics and convert
//! them to a JSON error; panics never unwind across the C ABI.

use crate::commands::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, dispatch_read_only, error_json};
use kw_kernel::Device;
use kw_storage::DATABASE_FILE;
use std::cell::RefCell;
use std::ffi::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;

/// Maximum accepted data-directory path length (bytes).
pub const MAX_DATA_DIR_BYTES: usize = 4096;

/// Opaque device handle exposed to C callers.
pub struct KwFfiDevice {
    device: Device,
}

const VERSION_BYTES: &[u8] = b"0.1.0\0";

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn set_last_error(text: String) {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = Some(text);
    });
}

fn take_last_error() -> Option<String> {
    LAST_ERROR.with(|slot| slot.borrow_mut().take())
}

fn contain<F>(work: F) -> String
where
    F: FnOnce() -> String,
{
    // The FFI contract deliberately isolates the closure: a panic in any
    // command handler is converted to a structured error and never unwinds
    // across the C ABI.
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(response) => response,
        Err(_) => error_json("KW-6001", "Rust panic contained at FFI boundary"),
    }
}

/// Static ABI/library version (NUL-terminated, caller must not free).
#[unsafe(no_mangle)]
pub extern "C" fn kw_ffi_version() -> *const c_char {
    VERSION_BYTES.as_ptr().cast()
}

/// Open an **already-initialized** device directory read-only.
///
/// Returns NULL on failure; the reason is available from [`kw_ffi_last_error`].
/// This function never creates a new device: `kw.db` and a `keystore-*.key` file
/// must already exist (`KW-6004` otherwise). The key file is not read. A database
/// of another schema version is refused with `KW-4002`, loose file modes with
/// `KW-4003`; neither is changed.
///
/// # Safety
///
/// `data_dir` must point to `data_dir_len` readable bytes for the duration of
/// the call, or be NULL when `data_dir_len` is zero (which is rejected).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kw_ffi_open(data_dir: *const u8, data_dir_len: usize) -> *mut KwFfiDevice {
    let outcome = catch_unwind(AssertUnwindSafe(|| unsafe {
        open_impl(data_dir, data_dir_len)
    }));
    match outcome {
        Ok(Ok(handle)) => Box::into_raw(handle),
        Ok(Err(error)) => {
            set_last_error(error);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error(error_json(
                "KW-6001",
                "Rust panic contained at FFI open boundary",
            ));
            ptr::null_mut()
        }
    }
}

unsafe fn open_impl(data_dir: *const u8, data_dir_len: usize) -> Result<Box<KwFfiDevice>, String> {
    if data_dir_len == 0 {
        return Err(error_json("KW-1001", "data_dir must not be empty"));
    }
    if data_dir_len > MAX_DATA_DIR_BYTES {
        return Err(error_json(
            "KW-1001",
            format!("data_dir exceeds {MAX_DATA_DIR_BYTES} bytes"),
        ));
    }
    if data_dir.is_null() {
        return Err(error_json("KW-1001", "data_dir pointer is null"));
    }
    let bytes = unsafe { std::slice::from_raw_parts(data_dir, data_dir_len) };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| error_json("KW-1001", "data_dir is not valid UTF-8"))?;
    if text.contains('\0') {
        return Err(error_json("KW-1001", "data_dir contains a NUL byte"));
    }
    let path = Path::new(text);
    if !path.exists() {
        return Err(error_json(
            "KW-6004",
            "device directory does not exist; read-only FFI does not create devices",
        ));
    }
    if !path.join(DATABASE_FILE).exists() || !has_key_file(path) {
        return Err(error_json(
            "KW-6004",
            "device is not initialized (kw.db or keystore-*.key missing); read-only FFI does not create devices",
        ));
    }
    // Strict read-only initialization: never create a database, identity,
    // schema or event. Empty/corrupt/missing-schema/missing-identity databases
    // are rejected by the storage/kernel checks below.
    let device = Device::open_existing_readonly(path)
        .map_err(|error| error_json(error.code(), error.detail()))?;
    Ok(Box::new(KwFfiDevice { device }))
}

/// Is there a key-encryption key file? A database without one is not a complete device. Only the
/// names are looked at.
fn has_key_file(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("keystore-") && name.ends_with(".key")
        })
    })
}

/// Execute one read-only JSON command.
///
/// `out_len` must be a valid writable pointer; the returned buffer contains
/// UTF-8 JSON and must be freed with [`kw_ffi_free`] using the same length.
/// Returns NULL only if `out_len` is NULL or the response cannot be allocated.
///
/// # Safety
///
/// `handle` must be a live handle from [`kw_ffi_open`] or NULL. `request` must
/// point to `request_len` readable bytes (or NULL with zero length). `out_len`
/// must be a writable `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kw_ffi_command(
    handle: *mut KwFfiDevice,
    request: *const u8,
    request_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: out_len was checked non-null; the caller guarantees writability.
    unsafe {
        *out_len = 0;
    }
    let response = contain(|| unsafe { command_impl(handle, request, request_len) });
    let response = if response.len() > MAX_RESPONSE_BYTES {
        error_json(
            "KW-1001",
            format!("response exceeds {MAX_RESPONSE_BYTES} bytes"),
        )
    } else {
        response
    };
    // SAFETY: out_len checked non-null.
    unsafe { buffer_from_vec(response.into_bytes(), out_len) }
}

unsafe fn command_impl(handle: *mut KwFfiDevice, request: *const u8, request_len: usize) -> String {
    // SAFETY: caller guarantees handle validity per the C contract.
    let Some(device) = (unsafe { handle.as_ref() }) else {
        return error_json("KW-6004", "null device handle");
    };
    if request_len == 0 {
        return error_json("KW-1001", "request must not be empty");
    }
    if request_len > MAX_REQUEST_BYTES {
        return error_json(
            "KW-1001",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        );
    }
    if request.is_null() {
        return error_json("KW-1001", "request pointer is null");
    }
    // SAFETY: request_len was checked and the caller guarantees readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(request, request_len) };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return error_json("KW-1001", "request is not valid UTF-8");
    };
    dispatch_read_only(&device.device, text)
}

/// Free a buffer previously returned by this library.
///
/// # Safety
///
/// `ptr` must come from this library and `len` must be its exact length; the
/// pair must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kw_ffi_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
    // SAFETY: contract requires a matching allocation from this library.
    drop(unsafe { Box::from_raw(slice) });
}

/// Free an opaque device handle. Passing NULL is a no-op.
///
/// # Safety
///
/// `handle` must be NULL or a live handle from [`kw_ffi_open`] that has not been
/// closed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kw_ffi_close(handle: *mut KwFfiDevice) {
    if handle.is_null() {
        return;
    }
    // SAFETY: contract requires a unique live handle.
    let handle = unsafe { Box::from_raw(handle) };
    let _ = catch_unwind(AssertUnwindSafe(|| drop(handle)));
}

/// Return the last open/ABI error as an allocated JSON buffer.
///
/// The error is consumed. The caller must free the returned buffer with
/// [`kw_ffi_free`].
///
/// # Safety
///
/// `out_len` must be NULL or a writable `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kw_ffi_last_error(out_len: *mut usize) -> *mut u8 {
    if out_len.is_null() {
        return ptr::null_mut();
    }
    let response = contain(|| {
        take_last_error().unwrap_or_else(|| error_json("KW-6001", "no FFI error recorded"))
    });
    // SAFETY: out_len checked non-null.
    unsafe { buffer_from_vec(response.into_bytes(), out_len) }
}

unsafe fn buffer_from_vec(bytes: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    let mut boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    // SAFETY: out_len checked non-null by callers before reaching here.
    unsafe {
        *out_len = len;
    }
    ptr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_is_contained_as_structured_error() {
        let response = contain(|| panic!("probe panic"));
        let value: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["code"], "KW-6001");
        assert!(
            value["detail"]
                .as_str()
                .unwrap()
                .contains("panic contained at FFI boundary")
        );
    }

    #[test]
    fn version_is_static_nul_terminated() {
        let version = unsafe { std::ffi::CStr::from_ptr(kw_ffi_version()) };
        assert_eq!(version.to_str().unwrap(), "0.1.0");
    }
}
