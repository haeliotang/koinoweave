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
# No network, no accounts, no hardware. Uses only the local `kw` binary.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KW="${KW:-$ROOT/target/debug/kw}"
if [ ! -x "$KW" ]; then
  echo "error: $KW not found; run: cargo build -p kw-cli" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/koinoweave-demo.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

POLICY="sha256:1111111111111111111111111111111111111111111111111111111111111111"
EVIDENCE="sha256:2222222222222222222222222222222222222222222222222222222222222222"
ANCHOR_AT="2026-11-08T12:00:00Z"
NOT_BEFORE="2026-11-01T00:00:00Z"
EXPIRES_AT="2026-12-01T00:00:00Z"

say() { printf '\n== %s ==\n' "$*"; }
kw() { "$KW" "$@"; }

say "0. Generate TEST-ONLY issuer and witness keys"
ISSUER_KEY="$TMP/issuer.key"
WITNESS_KEY="$TMP/witness.key"
ISSUER_PUB="$(kw dev keygen --out "$ISSUER_KEY" | awk -F': ' '/public_key_hex/{print $2}')"
WITNESS_PUB="$(kw dev keygen --out "$WITNESS_KEY" | awk -F': ' '/public_key_hex/{print $2}')"
echo "issuer pubkey:  $ISSUER_PUB"
echo "witness pubkey: $WITNESS_PUB"

say "1. Issue a single-use, 4-ration capability (TEST-ONLY issuer)"
CAP_FILE="$TMP/capability.json"
kw dev issue-capability \
  --issuer-key-file "$ISSUER_KEY" \
  --issuer-id demo-issuer \
  --key-id demo-issuer-key \
  --policy-digest "$POLICY" \
  --ticket-ref "AW/DEMO/ticket-1" \
  --max-quantity 4 \
  --max-offline-uses 1 \
  --min-witnesses 1 \
  --not-before "$NOT_BEFORE" \
  --expires-at "$EXPIRES_AT" \
  --out "$CAP_FILE" > "$TMP/issue.out"
CAP_DIGEST="$(awk -F': ' '/^digest/{print $2}' "$TMP/issue.out")"
echo "capability digest: $CAP_DIGEST"

setup_device() { # dir, station-label, peer-key-id, peer-pubkey
  local dir="$1" label="$2" peer_key_id="${3:-}" peer_pub="${4:-}"
  kw --data-dir "$dir" trust add \
    --issuer-id demo-issuer --key-id demo-issuer-key \
    --public-key "$ISSUER_PUB" --policy-digest "$POLICY" >/dev/null
  kw --data-dir "$dir" time anchor --at "$ANCHOR_AT" --uncertainty 0 --source demo >/dev/null
  if [ -n "$peer_key_id" ]; then
    kw --data-dir "$dir" peer add --key-id "$peer_key_id" --public-key "$peer_pub" --label "$label" >/dev/null
  fi
}

say "2. Station: trust issuer, anchor time, register stock, admit capability"
STATION="$TMP/station"
setup_device "$STATION" "witness" "witness-1" "$WITNESS_PUB"
kw --data-dir "$STATION" stock add --item-id food-1 --class FOOD --unit RATION --quantity 10
kw --data-dir "$STATION" capability import --file "$CAP_FILE"

say "3. Station: prepare delivery, collect witness signature, commit"
PROPOSAL="$TMP/proposal.json"
WITNESS_SIG="$TMP/witness-sig.json"
kw --data-dir "$STATION" delivery prepare \
  --capability "$CAP_DIGEST" --item food-1 --quantity 2 \
  --evidence-digest "$EVIDENCE" --evidence-kind delivery-attestation \
  --witness-key-id witness-1 --out "$PROPOSAL"
kw dev witness-sign --proposal "$PROPOSAL" --witness-index 0 \
  --key-file "$WITNESS_KEY" --out "$WITNESS_SIG"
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
setup_device "$COORD" ""
STATION_KEY_ID="$(kw --data-dir "$STATION" pubkey | awk -F': ' '/key_id/{print $2}')"
STATION_PUB="$(kw --data-dir "$STATION" pubkey | awk -F': ' '/public_key_hex/{print $2}')"
kw --data-dir "$COORD" peer add --key-id "$STATION_KEY_ID" --public-key "$STATION_PUB" --label station >/dev/null
kw --data-dir "$COORD" receipt import --file "$BUNDLE"
kw --data-dir "$COORD" reconcile
kw --data-dir "$COORD" replay

say "6. Offline double-spend: one single-use capability copied to two stations"
DS_CAP="$TMP/capability-double.json"
kw dev issue-capability \
  --issuer-key-file "$ISSUER_KEY" \
  --issuer-id demo-issuer --key-id demo-issuer-key \
  --policy-digest "$POLICY" --ticket-ref "AW/DEMO/double-spend" \
  --max-quantity 4 --max-offline-uses 1 --min-witnesses 0 \
  --not-before "$NOT_BEFORE" --expires-at "$EXPIRES_AT" \
  --out "$DS_CAP" > "$TMP/ds-issue.out"
DS_DIGEST="$(awk -F': ' '/^digest/{print $2}' "$TMP/ds-issue.out")"
for station in "$TMP/station-one" "$TMP/station-two"; do
  setup_device "$station" ""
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
setup_device "$COORD2" ""
for station in "$TMP/station-one" "$TMP/station-two"; do
  key_id="$(kw --data-dir "$station" pubkey | awk -F': ' '/key_id/{print $2}')"
  pub="$(kw --data-dir "$station" pubkey | awk -F': ' '/public_key_hex/{print $2}')"
  kw --data-dir "$COORD2" peer add --key-id "$key_id" --public-key "$pub" --label station >/dev/null
  kw --data-dir "$COORD2" receipt import --file "$TMP/$(basename "$station")-bundle.json" >/dev/null
done
RECONCILE_OUT="$(kw --data-dir "$COORD2" reconcile)"
echo "$RECONCILE_OUT"
grep -q "OVER_QUANTITY" <<< "$RECONCILE_OUT"
grep -q "OVER_USE" <<< "$RECONCILE_OUT"
grep -q "CONFLICTS_PENDING_REVIEW" <<< "$RECONCILE_OUT"
grep -q "status=CONFLICTS_PENDING_REVIEW" <<< "$RECONCILE_OUT"
kw --data-dir "$COORD2" replay

say "DEMO PASSED"
echo "Offline admission, witnessed delivery, framed bundle transport, provisional"
echo "reconciliation and deterministic replay all behaved as documented."
