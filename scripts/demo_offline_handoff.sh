#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

# End-to-end offline Koinoweave demo (Gate G1 software path + KW-003 framing).
#
# Scenario A (happy path): an issuer issues a KW-001 capability; a resource
# station admits it, reserves stock, collects a witness signature, commits a
# delivery and exports a KW-002 receipt bundle; the bundle travels as KW-003
# frames; a coordinator imports, reconciles and deterministically replays.
#
# Scenario B (offline double-spend): the same single-use capability is copied to
# two isolated stations; each delivers offline; after the bundles meet, the
# coordinator reconciliation reports OVER_QUANTITY and OVER_USE as preserved
# conflicts. Nothing is auto-settled.
#
# Scenario C (key replacement): the station rotates its key, then replaces a
# compromised one with its recovery file; the coordinator learns both from public
# records, and an exported checkpoint shows that the ledger is still complete.
#
# No network, no accounts, no hardware. Uses only the local `kw` binary.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KW="${KW:-${CARGO_TARGET_DIR:-$ROOT/target}/debug/kw}"
if [ ! -x "$KW" ]; then
  echo "error: $KW not found; run: cargo build -p kw-cli" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/koinoweave-demo.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

POLICY="sha256:1111111111111111111111111111111111111111111111111111111111111111"
EVIDENCE="sha256:2222222222222222222222222222222222222222222222222222222222222222"
ANCHOR_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# The smaller suite, to keep the demo fast; without --suite a device gets the stronger one.
SUITE="id-MLDSA65-Ed25519-SHA512"
# Demo only. A real passphrase is typed, or kept where only its owner can read it.
PASS="$TMP/passphrase"
(umask 077; echo "demo passphrase, not a secret" > "$PASS")

say() { printf '\n== %s ==\n' "$*"; }
kw() { "$KW" "$@"; }

field() { awk -F': ' -v name="$1" '$1 == name {print $2}'; }

say "0. Make TEST-ONLY issuer and witness identities"
ISSUER="$TMP/issuer"
WITNESS="$TMP/witness"
ISSUER_ID="$(kw dev identity --out "$ISSUER" --suite "$SUITE" | field identity_id)"
WITNESS_ID="$(kw dev identity --out "$WITNESS" --suite "$SUITE" | field identity_id)"
echo "issuer:  $ISSUER_ID"
echo "witness: $WITNESS_ID"

say "1. Issue a single-use, 4-ration capability (TEST-ONLY issuer)"
CAP_FILE="$TMP/capability.json"
kw dev issue-capability \
  --issuer "$ISSUER" \
  --policy-digest "$POLICY" \
  --ticket-ref "AW/DEMO/ticket-1" \
  --max-quantity 4 \
  --max-offline-uses 1 \
  --min-witnesses 1 \
  --out "$CAP_FILE" > "$TMP/issue.out"
CAP_DIGEST="$(field digest < "$TMP/issue.out")"
echo "capability digest: $CAP_DIGEST"

setup_device() { # dir
  local dir="$1"
  kw --data-dir "$dir" init --name "$(basename "$dir")" --suite "$SUITE" \
    --recovery-out "$dir.recovery" --passphrase-file "$PASS" >/dev/null
  kw --data-dir "$dir" identity export --out "$dir.identity.json" >/dev/null
  # Test capabilities state no provenance, so that has to be accepted explicitly.
  kw --data-dir "$dir" trust add \
    --identity-id "$ISSUER_ID" --records "$ISSUER/identity.json" --label demo-issuer \
    --policy-digest "$POLICY" --accept-unestablished-provenance >/dev/null
  kw --data-dir "$dir" time anchor --at "$ANCHOR_AT" --uncertainty 0 --source demo >/dev/null
}

add_station() { # coordinator dir, station dir
  kw --data-dir "$1" peer add --identity-id "$(kw --data-dir "$2" identity show | field identity_id)" \
    --records "$2.identity.json" --role executor --label "$(basename "$2")" >/dev/null
}

say "2. Station: create the device, trust issuer, anchor time, register stock, admit capability"
STATION="$TMP/station"
setup_device "$STATION"
kw --data-dir "$STATION" peer add --identity-id "$WITNESS_ID" \
  --records "$WITNESS/identity.json" --role witness --label witness >/dev/null
kw --data-dir "$STATION" stock add --item-id food-1 --class FOOD --unit RATION --quantity 10
kw --data-dir "$STATION" capability import --file "$CAP_FILE"

say "3. Station: prepare delivery, collect witness signature, commit"
PROPOSAL="$TMP/proposal.json"
WITNESS_SIG="$TMP/witness-sig.json"
kw --data-dir "$STATION" delivery prepare \
  --capability "$CAP_DIGEST" --item food-1 --quantity 2 \
  --evidence-digest "$EVIDENCE" --evidence-kind delivery-attestation \
  --witness "$WITNESS_ID" --out "$PROPOSAL"
kw dev witness-sign --proposal "$PROPOSAL" --witness "$WITNESS" --out "$WITNESS_SIG"
kw --data-dir "$STATION" delivery commit --proposal "$PROPOSAL" \
  --witness-sig "$WITNESS_SIG" --out "$TMP/receipt.json"
kw --data-dir "$STATION" stock list
kw --data-dir "$STATION" replay

say "4. Station: export receipt bundle and carry it over KW-003 frames"
BUNDLE="$TMP/bundle.json"
FRAMES="$TMP/frames.json"
BUNDLE_2="$TMP/bundle-after-frames.json"
kw --data-dir "$STATION" receipt export --out "$BUNDLE"
kw --data-dir "$STATION" bundle frames --input "$BUNDLE" --out "$FRAMES"
kw bundle reassemble --input "$FRAMES" --out "$BUNDLE_2"
cmp "$BUNDLE" "$BUNDLE_2"
echo "bundle survived fragmentation/reassembly byte-identically"

say "5. Coordinator: trust issuer, know the station key, import and reconcile"
COORD="$TMP/coordinator"
setup_device "$COORD"
add_station "$COORD" "$STATION"
kw --data-dir "$COORD" peer add --identity-id "$WITNESS_ID" \
  --records "$WITNESS/identity.json" --role witness --label witness >/dev/null
kw --data-dir "$COORD" receipt import --file "$BUNDLE"
kw --data-dir "$COORD" reconcile
kw --data-dir "$COORD" replay

say "6. Offline double-spend: one single-use capability copied to two stations"
DS_CAP="$TMP/capability-double.json"
kw dev issue-capability \
  --issuer "$ISSUER" \
  --policy-digest "$POLICY" --ticket-ref "AW/DEMO/double-spend" \
  --max-quantity 4 --max-offline-uses 1 --min-witnesses 0 \
  --out "$DS_CAP" > "$TMP/ds-issue.out"
DS_DIGEST="$(field digest < "$TMP/ds-issue.out")"
for station in "$TMP/station-one" "$TMP/station-two"; do
  setup_device "$station"
  kw --data-dir "$station" stock add --item-id "food-$(basename "$station")" \
    --class FOOD --unit RATION --quantity 10 >/dev/null
  kw --data-dir "$station" capability import --file "$DS_CAP" >/dev/null
  ITEM="food-$(basename "$station")"
  kw --data-dir "$station" delivery prepare \
    --capability "$DS_DIGEST" --item "$ITEM" --quantity 3 \
    --evidence-digest "$EVIDENCE" --out "$TMP/$(basename "$station")-proposal.json" >/dev/null
  kw --data-dir "$station" delivery commit \
    --proposal "$TMP/$(basename "$station")-proposal.json" >/dev/null
  kw --data-dir "$station" receipt export --out "$TMP/$(basename "$station")-bundle.json" >/dev/null
  kw --data-dir "$station" replay >/dev/null
done
COORD2="$TMP/coordinator-two"
setup_device "$COORD2"
for station in "$TMP/station-one" "$TMP/station-two"; do
  add_station "$COORD2" "$station"
  kw --data-dir "$COORD2" receipt import --file "$TMP/$(basename "$station")-bundle.json" >/dev/null
done
RECONCILE_OUT="$(kw --data-dir "$COORD2" reconcile)"
echo "$RECONCILE_OUT"
grep -q "OVER_QUANTITY" <<< "$RECONCILE_OUT"
grep -q "OVER_USE" <<< "$RECONCILE_OUT"
grep -q "CONFLICTS_PENDING_REVIEW" <<< "$RECONCILE_OUT"
grep -q "status=CONFLICTS_PENDING_REVIEW" <<< "$RECONCILE_OUT"
kw --data-dir "$COORD2" replay

say "7. Station: rotate the key, deliver again, then recover from a compromise"
CHECKPOINT="$TMP/checkpoint.json"
kw --data-dir "$STATION" identity rotate --accept-until "$ANCHOR_AT" >/dev/null 2>&1 && {
  echo "error: a rotation that ends the old key at once must be refused" >&2; exit 1; }
kw --data-dir "$STATION" identity rotate --accept-until 2100-01-01T00:00:00Z \
  --checkpoint-out "$CHECKPOINT"
CAP_2="$TMP/capability-2.json"
CAP_2_DIGEST="$(kw dev issue-capability --issuer "$ISSUER" --policy-digest "$POLICY" \
  --ticket-ref "AW/DEMO/ticket-2" --max-quantity 4 --out "$CAP_2" | field digest)"
kw --data-dir "$STATION" capability import --file "$CAP_2" >/dev/null
kw --data-dir "$STATION" delivery prepare --capability "$CAP_2_DIGEST" --item food-1 \
  --quantity 1 --evidence-digest "$EVIDENCE" --out "$PROPOSAL" >/dev/null
kw --data-dir "$STATION" delivery commit --proposal "$PROPOSAL" >/dev/null
kw --data-dir "$STATION" receipt export --out "$BUNDLE"
kw --data-dir "$STATION" identity recover --recovery-file "$STATION.recovery" \
  --passphrase-file "$PASS" --recovery-out "$STATION.recovery-2" \
  --reason key-compromise --confirm
kw --data-dir "$STATION" identity export --out "$STATION.identity.json"
kw --data-dir "$STATION" ledger checkpoint verify --file "$CHECKPOINT"
kw --data-dir "$STATION" replay

say "8. Coordinator: receipts by the rotated key, then the recovery"
kw --data-dir "$COORD" receipt import --file "$BUNDLE"
kw --data-dir "$COORD" identity import --records "$STATION.identity.json"
kw --data-dir "$COORD" peer list
kw --data-dir "$COORD" replay

say "DEMO PASSED"
echo "Offline admission, witnessed delivery, framed bundle transport, provisional"
echo "reconciliation, key replacement and deterministic replay all behaved as documented."
