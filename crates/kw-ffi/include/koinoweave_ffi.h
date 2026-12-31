/*
 * SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * Koinoweave read-only FFI (G2A-T02)
 *
 * Ownership:
 *   - kw_ffi_open returns an opaque handle or NULL. On NULL, call
 *     kw_ffi_last_error(), then free the returned buffer with kw_ffi_free().
 *     It never creates a device and changes nothing on disk. KW-6004: no complete
 *     device; KW-4002: database of another schema version; KW-4003: files open to
 *     other users.
 *   - kw_ffi_command returns a heap buffer of UTF-8 JSON and writes its byte
 *     length to out_len. Free it exactly once with kw_ffi_free(ptr, len).
 *   - kw_ffi_version returns a static NUL-terminated string; do not free it.
 *
 * Threading: handles are NOT thread-safe. Serialize access on one thread.
 *
 * Protocol:
 *   Request:  {"cmd":"<name>"} with no other fields.
 *   Response: {"api":{"name":"kw-ffi-json","version":"0.2.0"},
 *              "ok":true,"result":...}
 *             or {"api":...,"ok":false,"code":"KW-....","detail":"..."}
 *
 * Only read-only commands are available: status, capabilities, stock, receipts,
 * proposals, replay, audit, trust, peers, time, version. Each result is the JSON of
 * the matching `kw --json` command, but audit is the kernel snapshot
 * (format "kw-audit-export/2"), not the export of `kw audit`
 * (format "kw-traceweave-export/2"). Results name identities
 * (identity_id, key_epoch, key_id, suite); public_key is base64 and belongs to its
 * suite. unaccepted_receipts in the status are signed receipts that were refused and
 * are not counted; if there are any, show them, they need review.
 * No result contains a secret. State-changing commands
 * are rejected with KW-6005 until the T04 surface is separately reviewed.
 */
#ifndef KOINOWEAVE_FFI_H
#define KOINOWEAVE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *kw_ffi_version(void);

/* Returns NULL on failure; see kw_ffi_last_error(). Never creates a device. */
void *kw_ffi_open(const uint8_t *data_dir, size_t data_dir_len);

void kw_ffi_close(void *handle);

/* Returns an allocated JSON response buffer; free with kw_ffi_free(). */
uint8_t *kw_ffi_command(void *handle,
                        const uint8_t *request,
                        size_t request_len,
                        size_t *out_len);

/* Returns an allocated JSON error buffer; the error is consumed. */
uint8_t *kw_ffi_last_error(size_t *out_len);

/* Free a buffer returned by this library. Do not free twice. */
void kw_ffi_free(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KOINOWEAVE_FFI_H */
