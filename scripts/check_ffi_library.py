#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Load a built kw-ffi library the way an application does and use its C interface.

It creates a device with the given `kw` binary, reads its status through the library, and checks
the error path, the exported names and that the bundled AWS-LC is the one linked.

Usage: python3 -I scripts/check_ffi_library.py LIBRARY KW
"""

from __future__ import annotations

import ctypes
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "crates" / "kw-ffi" / "include" / "koinoweave_ffi.h"
Buffer = ctypes.POINTER(ctypes.c_uint8)


def check(condition: bool, text: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {text}")
    print(f"ok    {text}")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    path, kw = (Path(argument).resolve() for argument in sys.argv[1:])
    library = ctypes.CDLL(str(path))
    check(True, f"loaded {path.name}")
    names = sorted(set(re.findall(r"\b(kw_ffi_\w+)\(", HEADER.read_text("utf-8"))))
    check(len(names) == 6 and all(hasattr(library, name) for name in names), "exports every function of the header")

    lock = tomllib.loads((ROOT / "Cargo.lock").read_text("utf-8"))
    version = next(p["version"] for p in lock["package"] if p["name"] == "aws-lc-sys")
    found = set(re.findall(rb"aws_lc_\d+_\d+_\d+_", path.read_bytes()))
    check(found == {f"aws_lc_{version.replace('.', '_')}_".encode()}, f"links the bundled AWS-LC of aws-lc-sys {version}")

    library.kw_ffi_version.restype = ctypes.c_char_p
    library.kw_ffi_open.restype = ctypes.c_void_p
    library.kw_ffi_open.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    library.kw_ffi_close.argtypes = [ctypes.c_void_p]
    library.kw_ffi_close.restype = None
    library.kw_ffi_command.restype = Buffer
    library.kw_ffi_command.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    library.kw_ffi_last_error.restype = Buffer
    library.kw_ffi_last_error.argtypes = [ctypes.POINTER(ctypes.c_size_t)]
    library.kw_ffi_free.argtypes = [Buffer, ctypes.c_size_t]
    library.kw_ffi_free.restype = None

    def take(call, *arguments) -> dict:
        size = ctypes.c_size_t()
        buffer = call(*arguments, ctypes.byref(size))
        check(bool(buffer), "a response buffer")
        text = ctypes.string_at(buffer, size.value)
        library.kw_ffi_free(buffer, size.value)
        return json.loads(text)

    check(re.fullmatch(rb"\d+\.\d+\.\d+", library.kw_ffi_version()) is not None, "reports its version")
    with tempfile.TemporaryDirectory() as folder:
        missing = str(Path(folder, "missing")).encode()
        check(not library.kw_ffi_open(missing, len(missing)), "refuses a directory that does not exist")
        check("KW-6004" in json.dumps(take(library.kw_ffi_last_error)), "with KW-6004")

        device, passphrase = Path(folder, "device"), Path(folder, "passphrase")
        passphrase.touch(mode=0o600)
        passphrase.write_text("library check only\n")
        subprocess.run([kw, "--data-dir", device, "init", "--recovery-out", Path(folder, "recovery"),
                        "--passphrase-file", passphrase], check=True, stdout=subprocess.DEVNULL)
        where = str(device).encode()
        handle = library.kw_ffi_open(where, len(where))
        check(bool(handle), "opens a device")
        request = b'{"cmd":"status"}'
        status = json.dumps(take(library.kw_ffi_command, handle, request, len(request)))
        library.kw_ffi_close(handle)
        check('"ok": true' in status and "id-MLDSA87-ECDSA-P384-SHA512" in status, "reads its status")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
