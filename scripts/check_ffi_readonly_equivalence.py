#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""CLI/FFI read-only contract equivalence check (G2A-T03, producer self-check).

Compares the read-only JSON surface exposed by `kw-ffi` with the existing CLI
(`kw ... --json`) on the same device state. Read-only commands must not mutate
protocol state. Error cases at the FFI command protocol layer are checked
explicitly (invalid JSON, unknown command, state-changing command, oversized and
invalid-UTF-8 requests).

This is a producer self-check, not an independent acceptance record and not a
gate. It is intentionally limited to the T02 read-only surface; state-changing
CLI/FFI equivalence belongs to T04 after review.

Usage:
    cargo build -p kw-cli -p kw-ffi --example ffi_probe
    python3 scripts/check_ffi_readonly_equivalence.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target").resolve()
KW = TARGET / "debug" / "kw"
PROBE = TARGET / "debug" / "examples" / "ffi_probe"

POLICY = "sha256:" + "1" * 64
EVIDENCE = "sha256:" + "2" * 64
ANCHOR = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
# The smaller suite, to keep the check fast.
SUITE = "id-MLDSA65-Ed25519-SHA512"

failures: list[str] = []


def fail(message: str) -> None:
    failures.append(message)
    print(f"FAIL {message}")


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"PASS {message}")
    else:
        fail(message)


def run(args: list[str], *, check_exit: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(args, text=True, capture_output=True, cwd=ROOT)
    if check_exit and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(args)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def cli(data_dir: str, *args: str, json_out: bool = True) -> subprocess.CompletedProcess:
    command = [str(KW), "--data-dir", data_dir]
    if json_out:
        command.append("--json")
    command.extend(args)
    return run(command)


def cli_json(data_dir: str, *args: str) -> object:
    proc = cli(data_dir, *args)
    return json.loads(proc.stdout)


def ffi(data_dir: str, request: str | bytes) -> dict:
    if isinstance(request, bytes):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(request)
            path = handle.name
        try:
            proc = run([str(PROBE), data_dir, f"@{path}"], check_exit=False)
        finally:
            Path(path).unlink(missing_ok=True)
    else:
        proc = run([str(PROBE), data_dir, request], check_exit=False)
    if not proc.stdout.strip():
        raise RuntimeError(f"ffi_probe produced no JSON: {proc.stderr}")
    return json.loads(proc.stdout)


def setup_device() -> tuple[str, str]:
    temp = tempfile.TemporaryDirectory()
    base = Path(temp.name)
    device_dir = str(base / "device")
    issuer = str(base / "issuer")
    witness = str(base / "witness")
    capability = str(base / "capability.json")
    proposal = str(base / "proposal.json")

    passphrase = base / "passphrase"
    passphrase.touch(mode=0o600)
    passphrase.write_text("equivalence check only\n")

    def identity(out: str) -> str:
        made = run([str(KW), "dev", "identity", "--out", out, "--suite", SUITE]).stdout
        return next(
            line.split(": ", 1)[1] for line in made.splitlines() if line.startswith("identity_id:")
        )

    issuer_id = identity(issuer)
    witness_id = identity(witness)

    issue = run(
        [
            str(KW),
            "dev",
            "issue-capability",
            "--issuer",
            issuer,
            "--policy-digest",
            POLICY,
            "--ticket-ref",
            "AW/TEST/ffi-equivalence",
            "--max-quantity",
            "10",
            "--max-offline-uses",
            "2",
            "--min-witnesses",
            "0",
            "--out",
            capability,
        ]
    ).stdout
    digest = next(line.split(": ", 1)[1] for line in issue.splitlines() if line.startswith("digest:"))

    cli(device_dir, "init", "--recovery-out", str(base / "recovery"),
        "--passphrase-file", str(passphrase), "--suite", SUITE, json_out=False)
    cli(device_dir, "trust", "add", "--identity-id", issuer_id,
        "--records", str(Path(issuer) / "identity.json"), "--policy-digest", POLICY,
        "--accept-unestablished-provenance", json_out=False)
    cli(device_dir, "peer", "add", "--identity-id", witness_id,
        "--records", str(Path(witness) / "identity.json"), "--role", "witness", json_out=False)
    cli(device_dir, "time", "anchor", "--at", ANCHOR, "--uncertainty", "0", json_out=False)
    cli(device_dir, "stock", "add", "--item-id", "food-1", "--class", "FOOD", "--unit", "RATION",
        "--quantity", "10", json_out=False)
    cli(device_dir, "capability", "import", "--file", capability, json_out=False)
    cli(device_dir, "delivery", "prepare", "--capability", digest, "--item", "food-1",
        "--quantity", "2", "--evidence-digest", EVIDENCE, "--out", proposal, json_out=False)
    cli(device_dir, "delivery", "commit", "--proposal", proposal, json_out=False)

    # Keep the TemporaryDirectory alive for the process lifetime.
    global _TEMP
    _TEMP = temp
    return device_dir, digest


def compare_status(cli_status: dict, ffi_status: dict) -> None:
    keys = [
        "identity_id",
        "key_epoch",
        "key_id",
        "suite",
        "public_key",
        "wr_key_id",
        "identity_state",
        "identity_diverged",
        "signing_purposes",
        "device_name",
        "data_dir",
        "event_count",
        "last_event_seq",
        "pending_outbox",
        "table_counts",
        "capability_status_counts",
    ]
    for key in keys:
        check(cli_status.get(key) == ffi_status.get(key), f"status.{key} matches CLI")
    check(
        cli_status["time"]["confidence"] == ffi_status["time"]["confidence"],
        "status.time.confidence matches CLI",
    )
    check(
        cli_status["time"]["anchor_source"] == ffi_status["time"]["anchor_source"],
        "status.time.anchor_source matches CLI",
    )


def main() -> int:
    if not KW.exists():
        print(f"error: {KW} missing; run: cargo build -p kw-cli", file=sys.stderr)
        return 2
    if not PROBE.exists():
        print(f"error: {PROBE} missing; run: cargo build -p kw-ffi --example ffi_probe", file=sys.stderr)
        return 2

    device_dir, _digest = setup_device()

    # Read-only surface equivalence.
    compare_status(cli_json(device_dir, "status"), ffi(device_dir, '{"cmd":"status"}')["result"])

    for name, cmd in [
        ("capabilities", "capability list"),
        ("stock", "stock list"),
        ("receipts", "receipt list"),
        ("proposals", "delivery list"),
        ("trust", "trust list"),
        ("peers", "peer list"),
    ]:
        cli_value = cli_json(device_dir, *cmd.split())
        ffi_value = ffi(device_dir, json.dumps({"cmd": name}))["result"]
        check(cli_value == ffi_value, f"{name} list matches CLI")

    cli_replay = cli_json(device_dir, "replay")
    ffi_replay = ffi(device_dir, '{"cmd":"replay"}')["result"]
    check(cli_replay == ffi_replay, "replay report matches CLI")
    check(cli_replay["projections_match"] is True, "CLI replay projections consistent")

    # The one command whose result is not the CLI output, as documented in the header.
    audit = ffi(device_dir, '{"cmd":"audit"}')["result"]
    check(audit["format"] == "kw-audit-export/2", "FFI audit is the kernel snapshot")
    check(
        cli_json(device_dir, "audit")["format"] == "kw-traceweave-export/2",
        "CLI audit is the Traceweave export",
    )

    # A directory without a device is refused and stays as it is.
    with tempfile.TemporaryDirectory() as empty:
        opened = run([str(PROBE), empty, '{"cmd":"status"}'], check_exit=False)
        check("KW-6004" in opened.stdout + opened.stderr, "no device -> KW-6004")
        check(not any(Path(empty).iterdir()), "opening creates no device")

    # Error cases at the read-only command protocol layer.
    check(ffi(device_dir, "not json")["code"] == "KW-1001", "invalid JSON -> KW-1001")
    check(ffi(device_dir, '{"cmd":"nope"}')["code"] == "KW-6001", "unknown command -> KW-6001")
    check(
        ffi(device_dir, '{"cmd":"stock add"}')["code"] == "KW-6005",
        "state-changing command rejected -> KW-6005",
    )
    for command in ["init", "identity recover", "crypto-policy forbid", "keystore rotate-kek"]:
        check(
            ffi(device_dir, json.dumps({"cmd": command}))["code"] == "KW-6005",
            f"{command} rejected -> KW-6005",
        )
    oversized = b"a" * (1024 * 1024 + 1)
    check(ffi(device_dir, oversized)["code"] == "KW-1001", "oversized request -> KW-1001")
    check(ffi(device_dir, b"\xff\xfe")["code"] == "KW-1001", "invalid UTF-8 -> KW-1001")

    # No read-only command may change protocol state.
    before = ffi(device_dir, '{"cmd":"replay"}')["result"]
    for command in [
        "status",
        "capabilities",
        "stock",
        "receipts",
        "proposals",
        "audit",
        "trust",
        "peers",
        "time",
        "version",
    ]:
        response = ffi(device_dir, json.dumps({"cmd": command}))
        check(response["ok"] is True, f"read-only command {command} succeeds")
    after = ffi(device_dir, '{"cmd":"replay"}')["result"]
    check(before["digest_live"] == after["digest_live"], "read-only calls leave live state digest unchanged")
    check(before["events"] == after["events"], "read-only calls append no events")
    check(ffi(device_dir, '{"cmd":"status"}')["result"]["event_count"] == cli_json(device_dir, "status")["event_count"], "event count unchanged after read-only calls")

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s) failed")
        return 1
    print("FFI read-only / CLI equivalence: ALL CHECKS PASSED")
    print("Note: producer self-check only; not an independent acceptance record, not a gate.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
