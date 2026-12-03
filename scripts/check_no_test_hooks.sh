#!/bin/sh
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Standing check: no production dependency tree of kw-cli enables a test-only hook.
# Every check has a positive control that must observe the hook when it is switched on,
# so a check that silently stops matching turns red instead of green.
set -eu
cd "$(dirname "$0")/.."

has_hooks() {
    # Does the inverted tree of package $1 show $1's own test-hooks feature enabled?
    # Remaining arguments are extra cargo arguments.
    pkg=$1
    shift
    cargo tree -e features -i "$pkg" "$@" 2>/dev/null | grep -q "$pkg feature \"test-hooks\""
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

# 3. The embedded Hyphaweave verifier library: its check-skip hook is never enabled, not even
#    by kw-cli's own test-hooks build.
for extra in "" "--features test-hooks"; do
    # shellcheck disable=SC2086
    if has_hooks hyphaweave-verify -p kw-cli $extra; then
        echo "FAIL: kw-cli ${extra:-default} tree enables hyphaweave-verify/test-hooks" >&2
        exit 1
    fi
done
if ! has_hooks hyphaweave-verify -p kw-weave-intake --features hyphaweave-verify/test-hooks; then
    echo "FAIL: positive control did not observe hyphaweave-verify/test-hooks; check is inert" >&2
    exit 1
fi

# 4. The Hyphaweave command-line crate (which enables that hook) is never a dependency.
tree=$(cargo tree --workspace -e normal,build,dev --prefix none 2>/dev/null)
if ! printf '%s\n' "$tree" | grep -q '^hyphaweave-verify v'; then
    echo "FAIL: positive control did not observe hyphaweave-verify in the workspace tree" >&2
    exit 1
fi
if printf '%s\n' "$tree" | grep -q '^hyphaweave-verify-rs v'; then
    echo "FAIL: hyphaweave-verify-rs is a workspace dependency" >&2
    exit 1
fi

echo "ok: no test-hooks in kw-cli production trees (kw-bridge-weave, kw-weave-intake, hyphaweave-verify); hyphaweave-verify-rs absent; positive controls present"
