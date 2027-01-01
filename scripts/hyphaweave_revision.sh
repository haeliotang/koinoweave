#!/bin/sh
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Print the commit of the Hyphaweave verifier with the major version $1 that Cargo.lock pins.
set -eu
cd "$(dirname "$0")/.."
revision=$(awk -v major="$1" -F '[#"]' '
    /^name = / { found = $2 == "hyphaweave-verify" }
    /^version = / { wanted = index($2, major ".") == 1 }
    /^source = / && found && wanted { print $(NF - 1) }' Cargo.lock)
if ! printf '%s\n' "$revision" | grep -Eqx '[0-9a-f]{40}'; then
    echo "FAIL: not exactly one pinned hyphaweave-verify $1.x: '$revision'" >&2
    exit 1
fi
echo "$revision"
