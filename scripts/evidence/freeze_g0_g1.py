#!/usr/bin/env python3
"""Freeze a dated G0/G1 candidate acceptance evidence package.

This script is deliberately conservative:

* it refuses to run unless the git worktree is clean;
* it records the candidate product commit and the evidence revision separately;
* it runs the full test suite, the independent Python validator, the offline
  demo, clippy and the focused fault-injection suite, capturing raw output,
  exit codes and durations;
* it binds protocol docs, schemas, fixtures, validators, tests and logs into a
  single SHA-256 manifest;
* it never writes ``granted: true``. GRANTED requires an independent
  reproduction and an explicit acceptance decision outside this script.

Usage (from a clean worktree):

    python3 scripts/evidence/freeze_g0_g1.py \
        --candidate e29502cf39b9581807a73386364d5dae770a4431

Verify a previously generated record:

    python3 scripts/evidence/freeze_g0_g1.py --verify <record-dir>
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CANDIDATE = "e29502cf39b9581807a73386364d5dae770a4431"
CANDIDATE_TAG = "v0.1.0-rc.1"
RECORD_FORMAT = "koinoweave-acceptance-record/1"
MANIFEST_FORMAT = "koinoweave-evidence-manifest/1"
RECORD_ANCHOR_FORMAT = "koinoweave-record-anchor/1"

# Paths that may differ between the candidate product commit and the evidence
# revision without requiring a new candidate record. Everything else is treated
# as a product-code change.
EVIDENCE_ONLY_PREFIXES = (
    "crates/kw-kernel/tests/faults.rs",
    "scripts/evidence/",
    "tests/fault-injection/",
    "docs/acceptance/",
)

# Files/directories bound by the artifact manifest (the record itself and logs
# are added to the manifest after commands run).
MANIFEST_PATHS = [
    "Cargo.toml",
    "Cargo.lock",
    "rustfmt.toml",
    "specs",
    "fixtures/contract",
    "tools/pyvalidator",
    "docs/protocols",
    "docs/architecture",
    "docs/security",
    "docs/adr",
    "docs/positioning.md",
    "crates",
    "apps",
    "tests/integration",
    "scripts/demo_offline_handoff.sh",
    "scripts/evidence",
]

FAULT_CLAIM_MAP = {
    "crash_before_commit_keeps_reservation_and_cancel_recovers_stock": "Crash before commit: reservation survives; cancel restores stock; replay consistent.",
    "crash_after_commit_keeps_receipt_and_outbox_and_recommit_is_idempotent": "Crash after commit: receipt and durable outbox survive; re-commit is idempotent.",
    "duplicate_import_and_import_order_do_not_change_preserved_conflicts": "Duplicate imports are idempotent; preserved conflict ids are stable and independent of bundle arrival order.",
    "replay_detects_corrupted_projection_and_refuses_to_claim_consistency": "Corrupted projection is detected by replay; no silent repair or false consistency claim.",
}


def python_package_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in ("jsonschema", "cryptography"):
        try:
            from importlib.metadata import version

            versions[name] = version(name)
        except Exception:  # noqa: BLE001 - diagnostic only
            versions[name] = "missing"
    return versions


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(args: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(
        args,
        cwd=cwd,
        text=True,
        capture_output=True,
        env=os.environ.copy(),
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_command(name: str, command: list[str], log_dir: Path, timeout: int = 1800) -> dict:
    log_path = log_dir / f"{name}.log"
    started = time.time()
    try:
        proc = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            env=os.environ.copy(),
            timeout=timeout,
        )
        exit_code = proc.returncode
        stdout, stderr = proc.stdout, proc.stderr
        timed_out = False
    except subprocess.TimeoutExpired as error:
        exit_code = 124
        stdout = error.stdout or ""
        stderr = (error.stderr or "") + f"\n[timed out after {timeout}s]"
        timed_out = True
    duration = round(time.time() - started, 3)
    log_path.write_text(
        f"$ {' '.join(command)}\n"
        f"# cwd: {ROOT}\n"
        f"# exit_code: {exit_code}\n"
        f"# duration_s: {duration}\n"
        f"# timed_out: {timed_out}\n"
        f"# started_utc: {utc_now()}\n\n"
        f"--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n"
    )
    return {
        "name": name,
        "command": command,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_s": duration,
        "log": f"logs/{log_path.name}",
        "log_sha256": sha256_file(log_path),
    }


def list_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for entry in paths:
        path = ROOT / entry
        if not path.exists():
            continue
        if path.is_file():
            files.append(path)
            continue
        for candidate in sorted(path.rglob("*")):
            if not candidate.is_file():
                continue
            if any(part in {"__pycache__", "target", ".git"} for part in candidate.parts):
                continue
            if candidate.suffix in {".pyc", ".log"} and "logs" not in candidate.parts:
                continue
            files.append(candidate)
    return sorted(set(files))


def tracked_files() -> set[str]:
    proc = sh(["git", "ls-files", "-z"])
    return {entry for entry in proc.stdout.split("\0") if entry}


def build_manifest(record_dir: Path, candidate: str) -> dict:
    # Bind only git-tracked repository files. Untracked local artifacts (OS
    # metadata, editor files) must never become part of an acceptance manifest,
    # otherwise a clean-clone reproduction cannot verify it.
    tracked = tracked_files()
    paths = [path for path in list_files(MANIFEST_PATHS) if path.relative_to(ROOT).as_posix() in tracked]
    # Evidence logs are generated during this run and are bound explicitly.
    log_dir = record_dir / "logs"
    paths.extend(sorted(log_dir.glob("*.log")))
    entries = []
    aggregate = hashlib.sha256()
    for path in paths:
        relative = path.relative_to(ROOT)
        digest = sha256_file(path)
        entries.append({"path": relative.as_posix(), "sha256": digest, "bytes": path.stat().st_size})
        aggregate.update(f"{digest}  {relative.as_posix()}\n".encode())
    manifest = {
        "format": MANIFEST_FORMAT,
        "candidate_product_sha": candidate,
        "manifest_scope": "git-tracked repository files at the evidence revision, plus evidence logs generated by this run",
        "generated_at_utc": utc_now(),
        "file_count": len(entries),
        "aggregate_sha256": aggregate.hexdigest(),
        "files": entries,
    }
    (record_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def changed_files(candidate: str, head: str) -> list[str]:
    proc = sh(["git", "diff", "--name-only", f"{candidate}..{head}"])
    if proc.returncode != 0:
        return [f"<git diff failed: {proc.stderr.strip()}>"]
    return [line for line in proc.stdout.splitlines() if line.strip()]


def product_diff(candidate: str, head: str) -> list[str]:
    # Restrict the comparison to product-code paths; test-only additions,
    # documentation and evidence tooling are recorded separately.
    proc = sh([
        "git",
        "diff",
        "--name-only",
        f"{candidate}..{head}",
        "--",
        "crates",
        "apps",
        "Cargo.toml",
        "Cargo.lock",
        "specs",
        "fixtures/contract",
        "tools/pyvalidator",
    ])
    if proc.returncode != 0:
        return [f"<git diff failed: {proc.stderr.strip()}>"]
    changed = [line for line in proc.stdout.splitlines() if line.strip()]
    return [
        path
        for path in changed
        if not (path.startswith("crates/") and "/tests/" in path)
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", default=DEFAULT_CANDIDATE, help="candidate product commit SHA")
    parser.add_argument("--verify", help="verify an existing record directory instead of generating")
    parser.add_argument("--tag", help="with --verify: require this annotated tag to carry record_anchor_sha256")
    parser.add_argument("--record-id", help="record directory name, e.g. G0-G1-2026-11-07-r3")
    parser.add_argument("--generation-note", default="", help="note recording the generation workspace context")
    parser.add_argument("--attach", action="append", default=[], help="file to copy into record attachments/")
    args = parser.parse_args()

    if args.verify:
        return verify_record(Path(args.verify), args.tag)

    if sh(["git", "rev-parse", "--is-inside-work-tree"]).stdout.strip() != "true":
        print("error: not inside a git worktree", file=sys.stderr)
        return 2
    dirty = sh(["git", "status", "--porcelain"]).stdout.strip()
    if dirty:
        print("error: worktree is dirty; commit or stash before freezing evidence", file=sys.stderr)
        print(dirty, file=sys.stderr)
        return 2
    head = sh(["git", "rev-parse", "HEAD"]).stdout.strip()
    candidate_proc = sh(["git", "rev-parse", args.candidate])
    if candidate_proc.returncode != 0:
        print(f"error: candidate commit {args.candidate} not found", file=sys.stderr)
        return 2
    candidate = candidate_proc.stdout.strip()
    candidate_tag = sh(["git", "describe", "--tags", "--exact-match", candidate]).stdout.strip() or None
    product_changes = product_diff(candidate, head)
    changed = changed_files(candidate, head)

    date = utc_now()[:10]
    record_id = args.record_id or f"G0-G1-{date}"
    record_dir = ROOT / "docs" / "acceptance" / "records" / record_id
    if record_dir.exists():
        print(f"error: {record_dir} already exists; refusing to overwrite evidence", file=sys.stderr)
        return 2
    log_dir = record_dir / "logs"
    log_dir.mkdir(parents=True)

    env_info = {
        "generated_at_utc": utc_now(),
        "hostname": platform.node(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "python_packages": python_package_versions(),
        "rustc": sh(["rustc", "--version"]).stdout.strip(),
        "cargo": sh(["cargo", "--version"]).stdout.strip(),
        "git_head": head,
        "candidate_product_sha": candidate,
        "candidate_tag": candidate_tag,
        "candidate_tag_expected": candidate_tag or CANDIDATE_TAG,
        "cargo_lock_sha256": sha256_file(ROOT / "Cargo.lock"),
        "cargo_home": os.environ.get("CARGO_HOME"),
        "workspace_dirty_before_run": bool(dirty),
        "changed_files_since_candidate": changed,
        "product_code_diff_since_candidate": product_changes,
        "product_code_matches_candidate": not product_changes,
        "uname": sh(["uname", "-a"]).stdout.strip(),
        "generation_cwd": str(ROOT),
        "generation_note": args.generation_note,
    }
    (record_dir / "environment.json").write_text(json.dumps(env_info, indent=2) + "\n")

    commands = [
        run_command("cargo_build_bins", ["cargo", "build", "-p", "kw-cli", "-p", "koinod"], log_dir),
        run_command("cargo_test_workspace", ["cargo", "test", "--workspace"], log_dir),
        run_command("cargo_test_faults", ["cargo", "test", "-p", "kw-kernel", "--test", "faults", "--", "--nocapture"], log_dir),
        run_command("cargo_test_receipt_collision", ["cargo", "test", "-p", "kw-kernel", "--test", "receipt_id_collision", "--", "--nocapture"], log_dir),
        run_command("cargo_test_g0_fixtures", ["cargo", "test", "-p", "kw-contract", "--test", "fixtures", "--", "--nocapture"], log_dir),
        run_command("python_validator", ["python3", "tools/pyvalidator/validator.py", "--fixtures", "fixtures/contract"], log_dir),
        run_command("offline_demo", ["./scripts/demo_offline_handoff.sh"], log_dir),
        run_command("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"], log_dir),
        run_command("fmt_check", ["cargo", "fmt", "--all", "--", "--check"], log_dir),
        run_command("faults_list", ["cargo", "test", "-p", "kw-kernel", "--test", "faults", "--", "--list"], log_dir),
    ]
    all_passed = all(command["exit_code"] == 0 for command in commands)

    manifest = build_manifest(record_dir, candidate)
    record_status = {
        "G0": {
            "implemented": True,
            "validated": all_passed,
            "granted": False,
            "basis": "Rust and Python validators independently agree on the committed fixture corpus and canonicalization vectors.",
            "missing_for_granted": "Independent reproduction record and reviewer sign-off.",
        },
        "G1": {
            "implemented": True,
            "validated": all_passed,
            "granted": False,
            "basis": "Workspace tests, fault-injection suite, offline demo and deterministic replay all pass against the candidate product commit.",
            "missing_for_granted": "Independent reproduction, dated scenario matrix sign-off and reviewer sign-off.",
        },
        "G2A": {"implemented": False, "validated": False, "granted": False},
        "G2": {"implemented": False, "validated": False, "granted": False},
        "G3": {"implemented": False, "validated": False, "granted": False},
        "G4": {
            "foundation_implemented": True,
            "implemented": False,
            "validated": False,
            "granted": False,
            "note": "receipt reconciliation and conflict preservation exist; final settlement is not implemented",
        },
        "G5": {"implemented": False, "validated": False, "granted": False},
        "real_pilot_authorization": {"granted": False},
    }
    record = {
        "record_format": RECORD_FORMAT,
        "record_id": record_id,
        "candidate_product_sha": candidate,
        "candidate_tag": candidate_tag,
        "evidence_revision_sha": head,
        "changed_files_since_candidate": changed,
        "product_code_diff_since_candidate": product_changes,
        "workspace_dirty_before_run": bool(dirty),
        "generated_at_utc": env_info["generated_at_utc"],
        "generated_by": "scripts/evidence/freeze_g0_g1.py (producer evidence; not an independent reviewer)",
        "all_commands_passed": all_passed,
        "commands": commands,
        "artifact_manifest_sha256": manifest["aggregate_sha256"],
        "artifact_manifest_file_count": manifest["file_count"],
        "statuses": record_status,
        "status_vocabulary": {
            "IMPLEMENTED": "The code path exists in the candidate product commit.",
            "VALIDATED": "A reproducible producer evidence package exists for this record. Not an independent acceptance.",
            "GRANTED": "An independent reviewer/authority accepted the gate after reproduction. Never auto-filled.",
        },
        "independent_reproduction": {
            "performed": False,
            "required_before_granted": True,
        },
        "deployment_authorization": False,
    }
    # Copy externally supplied evidence (for example an adversarial-finding memo)
    # into the record so it is covered by the record anchor.
    attachments_dir = record_dir / "attachments"
    attached_names = []
    for path in args.attach:
        source = Path(path)
        if not source.is_absolute():
            source = ROOT / source
        if not source.exists():
            print(f"error: attachment {source} does not exist", file=sys.stderr)
            return 2
        attachments_dir.mkdir(parents=True, exist_ok=True)
        destination = attachments_dir / source.name
        destination.write_bytes(source.read_bytes())
        attached_names.append(destination.relative_to(record_dir).as_posix())
    record["attachments"] = attached_names
    (record_dir / "candidate.json").write_text(json.dumps(record, indent=2) + "\n")

    fault_names = []
    for line in (log_dir / "faults_list.log").read_text().splitlines():
        line = line.strip()
        if line.endswith(": test"):
            fault_names.append(line[: -len(": test")].strip())
    fault_rows = []
    for name, claim in FAULT_CLAIM_MAP.items():
        fault_rows.append(
            f"| `{name}` | {'present' if name in fault_names else 'MISSING'} | {claim} |"
        )
    command_rows = "\n".join(
        f"| `{cmd['name']}` | `{' '.join(cmd['command'])}` | {cmd['exit_code']} | {cmd['duration_s']}s | [{cmd['log']}]({cmd['log']}) |"
        for cmd in commands
    )
    readme = f"""# G0/G1 Candidate Acceptance Evidence — {date}

**Status vocabulary.** IMPLEMENTED means the code path exists. VALIDATED means this record
contains reproducible producer evidence. GRANTED means an independent reviewer accepted the gate
after reproduction. **This record claims VALIDATED for G0 and G1 only; GRANTED is false and no
deployment authorization is granted.**

## Candidate baseline

| Field | Value |
| --- | --- |
| Product candidate commit | `{candidate}` |
| Candidate tag | `{candidate_tag or 'none'}` (expected `{candidate_tag or CANDIDATE_TAG}`) |
| Evidence revision | `{head}` |
| Changed files since candidate | {changed if changed else 'none'} |
| Product-code diff vs candidate | {product_changes if product_changes else 'none (test/tooling/docs changes only)'} |
| Generation context | {args.generation_note or 'not recorded'} |
| Worktree dirty before run | `{bool(dirty)}` |
| Rust | `{env_info['rustc']}` |
| Python | `{env_info['python']}` |
| `Cargo.lock` SHA-256 | `{env_info['cargo_lock_sha256']}` |
| Artifact manifest | `manifest.json` — aggregate `{manifest['aggregate_sha256']}` over {manifest['file_count']} files |

## Commands and raw results

| Name | Command | Exit | Duration | Log |
| --- | --- | ---: | ---: | --- |
{command_rows}

All commands passed: **{all_passed}**.

## Gate status

| Gate | IMPLEMENTED | VALIDATED (producer evidence) | GRANTED | Basis |
| --- | --- | --- | --- | --- |
| G0 — contract/crypto conformance | yes | {'yes' if all_passed else 'no'} | **no** | Dual validators agree on the fixture corpus; independent reproduction pending. |
| G1 — offline kernel | yes | {'yes' if all_passed else 'no'} | **no** | Workspace tests, fault-injection suite, offline demo and replay pass; independent reproduction pending. |
| G2A — real two-device offline handoff | no | no | no | Planned; see `docs/acceptance/G2A-plan.md`. |
| G2 — hardware transport | no | no | no | Not started. |
| G3 — anonymous identity | no | no | no | Not implemented. |
| G4 — settlement | partial foundation | no | no | Receipt reconciliation exists; final settlement is not implemented. |
| G5 — matrix integration | no | no | no | Adapter boundaries only. |
| Real pilot authorization | — | — | **no** | Separate institutional decision; not derivable from this record. |

## Fault-injection evidence (G1)

| Test | In suite | Claim exercised |
| --- | --- | --- |
{chr(10).join(fault_rows)}

## What this record does NOT establish

- It is producer-produced evidence, not an independent review. No reviewer has signed it.
- It does not establish production-grade privacy, security, anonymity, or hardware behavior.
- It does not authorize a field pilot or real-device deployment.
- It does not claim G2–G5 are passed.
- A later product-code change invalidates this record; generate a new candidate record.

## Reproduction

See `reproduction.md` in this directory. Verify the artifact manifest with:

```bash
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-{date}
```
"""
    (record_dir / "README.md").write_text(readme)
    reproduction = f"""# Reproduction instructions

This package was generated from the clean evidence revision `{head}` with the candidate product
commit `{candidate}`. Commands and raw output are recorded under `logs/` and summarised in
`candidate.json`.

```bash
git fetch --tags
# Check out the commit that contains this record directory (tagged
# evidence-G0-G1-{date} when published). The evidence itself was generated at
# evidence revision {head}.
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-{date}

cargo test --workspace
cargo test -p kw-kernel --test faults -- --nocapture
cargo test -p kw-contract --test fixtures -- --nocapture
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
./scripts/demo_offline_handoff.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Environment recorded at generation: `{env_info['platform']}`, Rust `{env_info['rustc']}`,
Python `{env_info['python']}`, `Cargo.lock` SHA-256 `{env_info['cargo_lock_sha256']}`.

If your build environment requires a writable Cargo home (for example a restricted sandbox), set
`CARGO_HOME` before running; record that value in your independent reproduction notes. This
record captured `CARGO_HOME={env_info['cargo_home']}`.

An independent reproduction must save its own raw logs, exit codes, environment and reviewer
statement in a **new** record. Do not overwrite or upgrade this record to `GRANTED`.
"""
    (record_dir / "reproduction.md").write_text(reproduction)
    (record_dir / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
    anchor = write_record_anchor(record_dir, record_id)

    print(json.dumps({
        "record": str(record_dir.relative_to(ROOT)),
        "candidate": candidate,
        "evidence_revision": head,
        "all_commands_passed": all_passed,
        "manifest_sha256": manifest["aggregate_sha256"],
        "manifest_files": manifest["file_count"],
        "record_anchor_sha256": anchor["anchor_sha256"],
        "record_files": anchor["file_count"],
    }, indent=2))
    return 0 if all_passed else 1


def write_record_anchor(record_dir: Path, record_id: str) -> dict:
    """Bind every record file (including manifest and metadata) by digest.

    The anchor is intentionally not self-referential: it excludes only itself.
    A verifier must compare its anchor to an external commitment (for example the
    annotated evidence-tag message) to detect tampering with the anchor file.
    """
    entries = []
    aggregate = hashlib.sha256()
    for path in sorted(record_dir.rglob("*")):
        if not path.is_file() or path.name == "record.anchor":
            continue
        relative = path.relative_to(record_dir).as_posix()
        digest = sha256_file(path)
        entries.append({"path": relative, "sha256": digest, "bytes": path.stat().st_size})
        aggregate.update(f"{digest}  {relative}\n".encode())
    anchor = {
        "format": RECORD_ANCHOR_FORMAT,
        "record_id": record_id,
        "anchor_sha256": aggregate.hexdigest(),
        "file_count": len(entries),
        "files": entries,
    }
    (record_dir / "record.anchor").write_text(json.dumps(anchor, indent=2) + "\n")
    return anchor


def verify_record(record_dir: Path, tag: str | None = None) -> int:
    record_dir = record_dir.resolve()
    manifest_path = record_dir / "manifest.json"
    candidate_path = record_dir / "candidate.json"
    if not manifest_path.exists() or not candidate_path.exists():
        print(f"error: {record_dir} is not a complete evidence record", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text())
    candidate = json.loads(candidate_path.read_text())
    failures: list[str] = []
    warnings: list[str] = []

    # 1. Artifact manifest.
    aggregate = hashlib.sha256()
    for entry in manifest["files"]:
        path = ROOT / entry["path"]
        if not path.exists():
            failures.append(f"missing: {entry['path']}")
            continue
        digest = sha256_file(path)
        if digest != entry["sha256"]:
            failures.append(f"hash mismatch: {entry['path']}")
        aggregate.update(f"{digest}  {entry['path']}\n".encode())
    if aggregate.hexdigest() != manifest["aggregate_sha256"]:
        failures.append("aggregate manifest digest mismatch")
    if candidate.get("artifact_manifest_sha256") != manifest["aggregate_sha256"]:
        failures.append("candidate.json does not reference this manifest digest")

    # 2. Record metadata invariants. GRANTED is a human decision and is never
    #    allowed to be true in an automated/producer record.
    for gate in ("G0", "G1"):
        status = candidate.get("statuses", {}).get(gate, {})
        if status.get("granted") is not False:
            failures.append(f"{gate}.granted must be false in this record")
    if candidate.get("deployment_authorization") is not False:
        failures.append("deployment_authorization must be false in this record")
    pilot = candidate.get("statuses", {}).get("real_pilot_authorization", {})
    if pilot.get("granted") is not False:
        failures.append("real_pilot_authorization.granted must be false")
    if candidate.get("workspace_dirty_before_run") is not False:
        failures.append("record was generated from a dirty worktree")

    # 3. Record anchor covers README/candidate/commands/logs, so tampering with
    #    metadata (for example flipping granted) is detectable.
    anchor_path = record_dir / "record.anchor"
    anchor_digest = None
    if anchor_path.exists():
        anchor = json.loads(anchor_path.read_text())
        anchor_aggregate = hashlib.sha256()
        for entry in anchor["files"]:
            path = record_dir / entry["path"]
            if not path.exists():
                failures.append(f"anchor entry missing: {entry['path']}")
                continue
            digest = sha256_file(path)
            if digest != entry["sha256"]:
                failures.append(f"anchor hash mismatch: {entry['path']}")
            anchor_aggregate.update(f"{digest}  {entry['path']}\n".encode())
        if anchor_aggregate.hexdigest() != anchor["anchor_sha256"]:
            failures.append("record anchor digest mismatch")
        anchor_digest = anchor["anchor_sha256"]
    else:
        warnings.append("legacy record without record.anchor; metadata is not bound by an anchor")

    # 4. External anchor: an annotated tag message must carry the anchor digest.
    if tag:
        if anchor_digest is None:
            failures.append("cannot check --tag without record.anchor")
        else:
            proc = sh(["git", "cat-file", "-p", f"refs/tags/{tag}"])
            if proc.returncode != 0:
                failures.append(f"tag {tag} not found")
            elif f"record_anchor_sha256={anchor_digest}" not in proc.stdout:
                failures.append(f"tag {tag} does not carry record_anchor_sha256={anchor_digest}")

    for warning in warnings:
        print(f"WARN {warning}")
    if failures:
        print("VERIFY FAILED")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print(f"VERIFY OK: {manifest['file_count']} files, aggregate {manifest['aggregate_sha256']}")
    if anchor_digest:
        print(f"RECORD ANCHOR OK: {anchor_digest}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
