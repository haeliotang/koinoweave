#!/bin/sh
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Standing check: no production dependency tree of kw-cli, koinod or kw-ffi enables a test-only
# hook, and no crate has a hook that this script does not know.
# Every check has a positive control that must observe the hook when it is switched on,
# so a check that silently stops matching turns red instead of green. Every tree is the one of
# Cargo.lock for all targets, and an error of cargo ends the script.
set -eu
cd "$(dirname "$0")/.."

cargo_tree() {
    if ! output=$(cargo tree --locked --target all "$@"); then
        echo "FAIL: cargo tree $*" >&2
        exit 2
    fi
}

has_feature() {
    # Does the inverted tree of package $1 show the feature $2 of $1 enabled? $1 can have a version.
    # Remaining arguments are extra cargo arguments.
    pkg=$1
    feature=$2
    shift 2
    cargo_tree -e "${edges:-features}" -i "$pkg" "$@"
    printf '%s\n' "$output" | grep -q "${pkg%@*} feature \"$feature\""
}

has_hooks() {
    pkg=$1
    shift
    has_feature "$pkg" test-hooks "$@"
}

# 1. kw-bridge-weave (J1a export hooks).
if has_hooks kw-bridge-weave -p kw-cli; then
    echo "FAIL: kw-cli production dependency tree enables kw-bridge-weave/test-hooks" >&2
    exit 1
fi
if ! has_hooks kw-bridge-weave -p kw-cli --features test-hooks; then
    echo "FAIL: positive control did not observe kw-bridge-weave/test-hooks; check is inert" >&2
    exit 1
fi

# 2. kw-weave-intake (J2b clock and fault hooks).
if has_hooks kw-weave-intake -p kw-cli; then
    echo "FAIL: kw-cli production dependency tree enables kw-weave-intake/test-hooks" >&2
    exit 1
fi
if ! has_hooks kw-weave-intake -p kw-cli --features test-hooks; then
    echo "FAIL: positive control did not observe kw-weave-intake/test-hooks; check is inert" >&2
    exit 1
fi

# 3. The embedded Hyphaweave verifier of weave-record/1: its check-skip hook is never enabled, not
#    even by kw-cli's own test-hooks build. The one of weave-record/2 has no features.
V1=hyphaweave-verify@1.0.2
for extra in "" "--features test-hooks"; do
    # shellcheck disable=SC2086
    if has_hooks "$V1" -p kw-cli $extra; then
        echo "FAIL: kw-cli ${extra:-default} tree enables hyphaweave-verify/test-hooks" >&2
        exit 1
    fi
done
if ! has_hooks "$V1" -p kw-weave-intake --features hyphaweave-verify/test-hooks; then
    echo "FAIL: positive control did not observe hyphaweave-verify/test-hooks; check is inert" >&2
    exit 1
fi
if ! cargo metadata --locked --format-version 1 | python3 -c '
import json, sys
found = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "hyphaweave-verify" and p["version"] == "2.0.0"]
sys.exit(len(found) != 1 or bool(found[0]["features"]))'; then
    echo "FAIL: hyphaweave-verify 2.0.0 is missing or has features" >&2
    exit 1
fi

# 3a. No program can write weave-record/1 (ADR 0015). Only tests have that code. The feature is off
#     in a production tree also with the hooks of kw-cli.
edges=normal,build,features
for crate in kw-bridge-weave kw-weave-intake; do
    for extra in "" "--features test-hooks"; do
        # shellcheck disable=SC2086
        if has_feature "$crate" retired-weave-1-writer -p kw-cli $extra; then
            echo "FAIL: kw-cli ${extra:-default} tree enables $crate/retired-weave-1-writer" >&2
            exit 1
        fi
    done
    if ! has_feature "$crate" retired-weave-1-writer -p kw-cli --features "$crate/retired-weave-1-writer"; then
        echo "FAIL: positive control did not observe $crate/retired-weave-1-writer; check is inert" >&2
        exit 1
    fi
done
edges=

# 4. The Hyphaweave command-line crate (which enables that hook) is never a dependency.
cargo_tree --workspace -e normal,build,dev --prefix none
tree=$output
if ! printf '%s\n' "$tree" | grep -q '^hyphaweave-verify v'; then
    echo "FAIL: positive control did not observe hyphaweave-verify in the workspace tree" >&2
    exit 1
fi
if printf '%s\n' "$tree" | grep -q '^hyphaweave-verify-rs v'; then
    echo "FAIL: hyphaweave-verify-rs is a workspace dependency" >&2
    exit 1
fi

# 5. koinod and kw-ffi never pull in the crates with hooks, so there is nothing to switch on.
for app in koinod kw-ffi; do
    cargo_tree -p "$app" -e normal,build --prefix none
    tree=$output
    if ! printf '%s\n' "$tree" | grep -q '^kw-kernel v'; then
        echo "FAIL: positive control did not observe kw-kernel in the tree of $app" >&2
        exit 1
    fi
    if printf '%s\n' "$tree" | grep -Eq '^(kw-bridge-weave|kw-weave-intake|hyphaweave-verify) v'; then
        echo "FAIL: $app depends on a crate with test hooks" >&2
        exit 1
    fi
done

# 6. The hook features of the workspace are exactly those checked above, and nothing but a hook
#    feature switches one on. A new one has to be added here first. The writer of weave-record/1 is
#    one of them, but dev-dependencies may switch it on.
python3 - <<'PYTHON'
import re, sys, tomllib
from pathlib import Path

WRITER = "retired-weave-1-writer"
KNOWN = {("kw-cli", "test-hooks"), ("kw-bridge-weave", "test-hooks"), ("kw-weave-intake", "test-hooks"),
         ("kw-bridge-weave", WRITER), ("kw-weave-intake", WRITER)}
HOOK = re.compile("test|(?<!de)fault|hook|" + WRITER, re.IGNORECASE)
found, problems = set(), []
for member in tomllib.loads(Path("Cargo.toml").read_text("utf-8"))["workspace"]["members"]:
    for path in sorted(Path().glob(member + "/Cargo.toml")):
        manifest = tomllib.loads(path.read_text("utf-8"))
        crate = manifest["package"]["name"]
        for name, enables in manifest.get("features", {}).items():
            if HOOK.search(name):
                found.add((crate, name))
            if name != WRITER and any(WRITER in item for item in enables):
                problems.append(f"{crate}: the feature {name} enables the writer of weave-record/1")
            elif not HOOK.search(name) and any(HOOK.search(item) for item in enables):
                problems.append(f"{crate}: the feature {name} enables {', '.join(enables)}")
        tables = [manifest, *manifest.get("target", {}).values()]
        for table in tables:
            for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                for name, value in table.get(section, {}).items():
                    enabled = value.get("features", []) if isinstance(value, dict) else []
                    if section == "dev-dependencies":
                        enabled = [item for item in enabled if item != WRITER]
                    if any(HOOK.search(item) for item in enabled):
                        problems.append(f"{crate}: the dependency {name} enables a test hook")
problems += [f"{crate}: the feature {name} is not known here" for crate, name in sorted(found - KNOWN)]
problems += [f"{crate}: the feature {name} does not exist" for crate, name in sorted(KNOWN - found)]
for problem in problems:
    print("FAIL: " + problem, file=sys.stderr)
sys.exit(bool(problems))
PYTHON

echo "ok: no test-hooks in the production trees of kw-cli (kw-bridge-weave, kw-weave-intake, hyphaweave-verify), koinod and kw-ffi; hyphaweave-verify-rs absent; no writer of weave-record/1; positive controls present"
