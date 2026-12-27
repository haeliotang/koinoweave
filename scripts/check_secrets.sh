#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Scan the committed content of every ref for secrets, merges included. Uncommitted files are not
# covered. Exceptions are in .gitleaks.toml only: a comment or a .gitleaksignore does not count.
#
# Usage: scripts/check_secrets.sh [REPOSITORY]      needs gitleaks
set -euo pipefail
config="$(cd "$(dirname "$0")/.." && pwd)/.gitleaks.toml"
repository="${1:-$(dirname "$config")}"

scan() {
    # -m shows what a merge commit brings in itself; without it git log leaves it out.
    gitleaks git --no-banner --redact --ignore-gitleaks-allow --config "$config" --log-opts="--all -m" "$@"
}

[ "$(git -C "$repository" rev-parse --is-shallow-repository)" = false ] || { echo "error: shallow clone" >&2; exit 1; }
if [ -e "$repository/.gitleaksignore" ] || [ -n "$(git -C "$repository" log --all --format=%h -- .gitleaksignore)" ]; then
    echo "error: .gitleaksignore hides findings; use .gitleaks.toml" >&2
    exit 1
fi

# Positive controls: the same scan of a small repository must find made-up tokens at ordinary paths,
# also with a comment that asks to be left alone and in a merge commit.
control=$(mktemp -d)
trap 'rm -rf "$control"' EXIT
commit() { git -C "$control" -c user.name=control -c user.email=control@example.org -c commit.gpgsign=false "$@"; }
token() {
    python3 -c 'import hashlib, sys; print("token = \"ghp_" + hashlib.sha256(sys.argv[1].encode()).hexdigest()[:36] + "\"")' "$1"
}
must_find() {
    if scan --log-level error "$control" >/dev/null 2>&1; then
        echo "error: gitleaks did not find the control token: $1" >&2
        exit 1
    fi
    rm -rf "$control/.git" "$control"/*
}
start() {
    git -C "$control" init -q -b main
    echo start >"$control/README.md"
    commit add -A
    commit commit -q -m start
}

start
scan --log-level error "$control" >/dev/null 2>&1 || { echo "error: gitleaks finds something in a clean repository" >&2; exit 1; }
rm -rf "$control/.git" "$control"/*

start
mkdir "$control/src"
token plain >"$control/src/settings.py"
commit add -A
commit commit -q -m plain
must_find "in a source file"

start
echo "$(token allowed) # gitleaks:allow" >"$control/settings.py"
commit add -A
commit commit -q -m allowed
must_find "with an allow comment"

start
commit checkout -q -b side
echo side >"$control/side.txt"
commit add -A
commit commit -q -m side
commit checkout -q main
echo main >"$control/main.txt"
commit add -A
commit commit -q -m main
commit merge -q --no-ff --no-commit side >/dev/null
token merged >"$control/settings.py"
commit add -A
commit commit -q -m merge
must_find "in a merge commit"

scan "$repository"
