#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The checks of the ci workflow, which calls this script gate by gate.
#
# Usage: scripts/run_checks.sh [--allow-not-run GATE]... [GATE...]      all gates by default
#        scripts/run_checks.sh --list
#
# Each gate ends as PASS, FAIL or NOT RUN. A missing tool is NOT RUN, and the result is then not
# green: exit 0 all passed, 1 a gate failed, 3 no failure but a gate was not run and not allowed to.
#
# KW_PYTHON         Python with the packages of tools/pyvalidator_v2/requirements.txt (default python3)
# KW_WEAVE_VECTORS, KW_WEAVE_2_VECTORS  Hyphaweave vectors of both versions (default: the checkouts
#                   that cargo made of the pinned commits)
# ANDROID_NDK_HOME  Android NDK (default: the pinned version below ANDROID_HOME)
set -euo pipefail
cd "$(dirname "$0")/.."

RUST=1.94.0
MSRV=1.89.0
NDK=26.3.11579264
GATES="fmt clippy build test test-hooks doc no-test-hooks weave-vectors ffi-equivalence demo ffi-library sbom
msrv android apache-licences reuse deny frozen-corpora links gate-controls crypto-inventory crypto-inventory-controls
validator-0.1 validator-0.2 validator-0.2-tests vectors-0.2 secrets"

export AWS_LC_SYS_USE_SYSTEM=0
export CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
export PYTHONDONTWRITEBYTECODE=1
# A check never installs anything. Without this, rustup fetches a missing toolchain by itself.
export RUSTUP_AUTO_INSTALL=0

not_run() {
    echo "NOT RUN: $*"
    exit 77
}

need() {
    command -v "$1" >/dev/null || not_run "$1 is not installed"
}

# Put exactly this Rust version first in PATH. Whatever `cargo` is found there is used if it fits.
rust() {
    if [ "$1" != "$RUST" ] || [ -n "${2:-}" ] || ! grep -q "^rustc $1 " <<<"$(rustc --version 2>/dev/null)"; then
        local cargo
        need rustup
        grep -q "^$1-" <<<"$(rustup toolchain list)" || not_run "Rust $1 is not installed"
        cargo=$(rustup which --toolchain "$1" cargo)
        PATH="$(dirname "$cargo"):$PATH"
        export PATH
    fi
    grep -q "^rustc $1 " <<<"$(rustc --version)" || { echo "error: rustc is not $1" >&2; exit 1; }
}

python_locked() {
    PYTHON="${KW_PYTHON:-python3}"
    "$PYTHON" -I - <<'EOF' || not_run "$PYTHON lacks the packages of tools/pyvalidator_v2/requirements.txt"
import importlib.metadata as installed, pathlib, re, sys
pins = pathlib.Path("tools/pyvalidator_v2/requirements.in").read_text()
try:
    sys.exit(any(installed.version(n) != v for n, v in re.findall(r"^([\w-]+)==(\S+)$", pins, re.M)))
except installed.PackageNotFoundError:
    sys.exit(1)
EOF
}

# Where cargo puts its results. With another place a file below target/ would be an old one.
TARGET="${CARGO_TARGET_DIR:-target}"
RELEASE="$TARGET/release"
LOGS="$TARGET/checks"

library() {
    case "$(uname -s)" in
        Darwin) echo "$RELEASE/libkw_ffi.dylib" ;;
        *) echo "$RELEASE/libkw_ffi.so" ;;
    esac
}

# The directory $2 in the checkout that cargo made of hyphaweave-verify, major version $1.
hyphaweave() {
    local revision checkout
    cargo fetch --locked >&2
    revision=$(scripts/hyphaweave_revision.sh "$1")
    checkout=$(echo "${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/hyphaweave-*/"${revision:0:7}")
    [ "$(git -C "$checkout" rev-parse HEAD)" = "$revision" ]
    echo "$checkout/$2"
}

# Run the tests with these arguments and check that they ran: see scripts/check_test_run.py.
tests() {
    local run="$1"
    shift
    mkdir -p "$LOGS"
    "$@" 2>&1 | tee "$LOGS/$run.log"
}

gate() {
    case "$1" in
    fmt) rust $RUST; cargo fmt --all --check ;;
    clippy) rust $RUST; cargo clippy --workspace --all-targets --locked -- -D warnings ;;
    build) rust $RUST; cargo build --workspace --all-targets --locked ;;
    test)
        rust $RUST
        tests workspace cargo test --workspace --locked --no-fail-fast
        cargo test --workspace --locked -- --ignored --list >"$LOGS/workspace.ignored"
        python3 scripts/check_test_run.py workspace "$LOGS/workspace.log" "$LOGS/workspace.ignored" ;;
    test-hooks)
        rust $RUST
        tests test-hooks cargo test --locked --no-fail-fast -p kw-cli -p kw-bridge-weave -p kw-weave-intake \
            --features kw-cli/test-hooks
        python3 scripts/check_test_run.py test-hooks "$LOGS/test-hooks.log" ;;
    doc) rust $RUST; RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked ;;
    no-test-hooks) rust $RUST; sh scripts/check_no_test_hooks.sh ;;
    weave-vectors)
        rust $RUST
        [ -n "${KW_WEAVE_VECTORS:-}" ] || KW_WEAVE_VECTORS=$(hyphaweave 1 vectors)
        [ -n "${KW_WEAVE_2_VECTORS:-}" ] || KW_WEAVE_2_VECTORS=$(hyphaweave 2 vectors-v2)
        export KW_WEAVE_VECTORS KW_WEAVE_2_VECTORS
        tests weave-vectors cargo test -p kw-weave-intake --locked --no-fail-fast --test vectors --test vectors_2 -- --ignored
        [ "$(grep -c '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$LOGS/weave-vectors.log")" -eq 2 ]
        python3 scripts/check_test_run.py weave-vectors "$LOGS/weave-vectors.log" ;;
    ffi-equivalence)
        rust $RUST
        cargo build --locked -p kw-cli -p kw-ffi --bins --example ffi_probe
        python3 scripts/check_ffi_readonly_equivalence.py ;;
    demo) rust $RUST; cargo build --locked -p kw-cli; ./scripts/demo_offline_handoff.sh ;;
    ffi-library)
        rust $RUST
        cargo build --release --locked -p kw-cli -p kw-ffi
        python3 -I scripts/check_ffi_library.py "$(library)" "$RELEASE/kw" ;;
    sbom)
        rust $RUST
        cargo build --release --locked -p kw-cli -p koinod -p kw-ffi
        python3 scripts/generate_sbom.py --out target/dist "$RELEASE/kw" "$RELEASE/koinod" "$(library)" ;;
    msrv) rust $MSRV; cargo build --workspace --locked ;;
    android)
        need rustup
        export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk/$NDK}"
        [ -d "$ANDROID_NDK_HOME" ] || not_run "Android NDK $NDK is not installed"
        rust $RUST rustup
        [ -d "$(rustc --print sysroot)/lib/rustlib/aarch64-linux-android" ] \
            || not_run "Rust $RUST has no target aarch64-linux-android"
        scripts/build_android.sh ;;
    apache-licences) rust $RUST; python3 scripts/check_apache_component_licenses.py ;;
    reuse) need reuse; reuse lint ;;
    deny) need cargo-deny; rust $RUST; cargo-deny --locked check ;;
    frozen-corpora) python3 scripts/check_frozen_corpora.py ;;
    links) python3 scripts/check_links.py ;;
    gate-controls) rust $RUST; python3 scripts/test_gates.py ;;
    crypto-inventory) rust $RUST; python3 scripts/check_crypto_inventory.py ;;
    crypto-inventory-controls) rust $RUST; python3 scripts/test_crypto_inventory.py ;;
    validator-0.1) python_locked; "$PYTHON" tools/pyvalidator/validator.py --fixtures fixtures/contract ;;
    validator-0.2) python_locked; "$PYTHON" -I tools/pyvalidator_v2/validator.py --corpus fixtures/contract-0.2 ;;
    validator-0.2-tests) python_locked; "$PYTHON" -I tools/pyvalidator_v2/test_validator.py ;;
    vectors-0.2) python_locked; "$PYTHON" -I tools/pyvalidator_v2/check_vectors.py crates/kw-crypto/tests/vectors ;;
    secrets)
        need gitleaks
        scripts/check_secrets.sh ;;
    *) echo "error: unknown gate $1" >&2; exit 2 ;;
    esac
}

if [ "${1:-}" = --one ]; then
    gate "$2"
    exit
fi

# Refuse everything that is not the name of one gate. An empty name, for example of an unset variable
# in a workflow, must not select nothing or everything.
known() {
    local name
    for name in $GATES; do
        if [ "$name" = "$1" ]; then return; fi
    done
    echo "error: unknown gate '$1'; see --list" >&2
    exit 2
}

allowed=" " selected=""
while [ $# -gt 0 ]; do
    case "$1" in
    --list) printf '%s\n' $GATES; exit ;;
    --allow-not-run) known "${2:-}"; allowed="$allowed$2 "; shift ;;
    -*) sed -n '7,8p' "$0" >&2; exit 2 ;;
    *) known "$1"; selected="$selected $1" ;;
    esac
    shift
done

failed=0 skipped=0 ran=0 summary=""
for name in ${selected:-$GATES}; do
    echo "== $name"
    code=0
    # A process of its own, so that `set -e` holds inside the gate.
    bash "$0" --one "$name" || code=$?
    case "$code" in
    0) result=PASS ran=1 ;;
    77)
        result="NOT RUN"
        if [[ "$allowed" == *" $name "* ]]; then result="NOT RUN (allowed)"; else skipped=1; fi ;;
    *) result="FAIL ($code)"; failed=1 ;;
    esac
    summary="$summary$(printf '%-27s %s' "$name" "$result")"$'\n'
done
printf '\n%s' "$summary"
[ $failed -eq 0 ] || exit 1
[ $skipped -eq 0 ] || { echo "not green: a gate was not run"; exit 3; }
[ $ran -eq 1 ] || { echo "not green: no gate was run"; exit 3; }
