#!/bin/sh
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/.."
prod=$(cargo tree -e features -i kw-bridge-weave -p kw-cli 2>/dev/null)
if printf '%s\n' "$prod" | grep -q 'test-hooks'; then
    echo "FAIL: kw-cli production dependency tree enables test-hooks" >&2
    printf '%s\n' "$prod" >&2
    exit 1
fi
control=$(cargo tree -e features -i kw-bridge-weave -p kw-cli --features test-hooks 2>/dev/null)
if ! printf '%s\n' "$control" | grep -q 'test-hooks'; then
    echo "FAIL: positive control did not observe test-hooks; check is inert" >&2
    exit 1
fi
echo "ok: test-hooks absent from kw-cli production; positive control present"
