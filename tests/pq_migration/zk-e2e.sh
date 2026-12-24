#!/usr/bin/env bash
# The whole PQ proof of concept on a local regtest chain, with real STARK proofs (our BLAKE2s STARKs by default;
# PQ_PROVE_MODE=compressed for SP1): legacy wallets of every seed scheme -> migrations (path 3 seed, path 2 keys, path 1 spend key with its delay) ->
# PQ transfers between two PQ wallets -> replay, tampering, undone blocks, restart. Writes the costs to a results file.
# From the first proof on there are nodes in a line: node 1 takes everything, node 2 gets it from node 1 and makes the
# blocks, node 3 comes late and gets it all from node 2.
#
# PQ_ZK_QUICK=1 stops after the execute-only checks, before any proof.
# usage: tests/pq_migration/zk-e2e.sh <dir with monerod, monero-wallet-rpc, pq-wallet-seed>
#                                     <dir with pq-wallet, pq-verify, pq-exec, pq-keygen> <results file>
set -euo pipefail

BIN=$(cd "$1" && pwd)
ZK=$(cd "$2" && pwd)
RESULTS=$3
MODE=${PQ_PROVE_MODE:-dedicated}
DATA=$(mktemp -d)
P=28921
WP=28925
D=http://127.0.0.1:$P
declare -A PIDS
WPID=
trap 'kill $WPID "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; rm -rf "$DATA"' EXIT

fail() {
  echo "FAIL: $*" >&2
  for f in "$DATA"/stdout?.log "$DATA"/monerod?.log; do [ -f "$f" ] && { echo "--- tail of $f" >&2; tail -25 "$f" >&2; }; done
  exit 1
}
ok() { echo "ok: $* ($SECONDS s)"; }
rpc_port() { echo $((P + 10 * ($1 - 1))); }
# <node> <method> <params>
dn() {
  curl -sf "http://127.0.0.1:$(rpc_port "$1")/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$2\",\"params\":$3}" || fail "node $1: rpc $2 did not answer"
}
d() {
  curl -sf "$D/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" || fail "rpc $1 did not answer"
}
dfile() { curl -sf "$D/json_rpc" -H 'Content-Type: application/json' --data-binary @"$1" || fail "rpc with $1 did not answer"; }
w() {
  curl -sf "http://127.0.0.1:$WP/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" || fail "wallet rpc $1 did not answer"
}
g() { sed -n "s/^$1: //p" <<<"$2"; }
row() { printf '%-44s %10s %9s %9s %8s %12s %12s\n' "$@" >> "$RESULTS"; }
pqw() { "$ZK/pq-wallet" "$DATA/$1.json" "${@:2}" --daemon "$D" --mode "$MODE"; }
bal() { g balance "$(pqw "$1" balance)"; }
info() { d pq_migration_info '{}' | jq -r ".result.$1"; }
# what is the same on nodes with the same chain
state() {
  dn "$1" pq_migration_info '{}' | jq -c '.result | [.height, .legacy_root, .pq_root, .pq_outputs, .migrated_amount, .waiting_amount, .pq_transfers, .block_items, .time]'
}
pool() { dn "$1" pq_get_pool '{}' | jq -c '[.result.items[]?.id] | sort'; }
# <what: state or pool>: until all nodes have the same
same() {
  local n equal
  for _ in $(seq 1200); do
    equal=1
    for n in "${!PIDS[@]}"; do [ "$("$1" "$n")" = "$("$1" 1)" ] || equal=0; done
    [ $equal = 1 ] && return 0
    sleep 0.1
  done
  for n in "${!PIDS[@]}"; do echo "node $n: $("$1" "$n")" >&2; done
  fail "the nodes do not have the same $1"
}
# [blocks]: node 2 makes them, once it has all that node 1 has
mine() {
  same pool
  dn 2 generateblocks "{\"amount_of_blocks\":${1:-1},\"wallet_address\":\"$(g address "$X")\"}" | jq -e '.result.blocks' >/dev/null || fail "no block"
  same state
}
pop() {
  local n
  for n in $(printf '%s\n' "${!PIDS[@]}" | sort -r); do
    curl -sf "http://127.0.0.1:$(rpc_port "$n")/pop_blocks" -H 'Content-Type: application/json' -d "{\"nblocks\":$1}" >/dev/null || fail "pop_blocks"
  done
}
# <time>: a block with this timestamp, at most 2 hours from now
later() {
  local t
  t=$(d get_block_template "{\"wallet_address\":\"$(g address "$X")\",\"reserve_size\":0}" | jq -r '.result.blocktemplate_blob')
  t=$(python3 -I - "$t" "$1" <<'PY'
import sys
b = bytes.fromhex(sys.argv[1])
varint = lambda n: bytes([n & 127 | 128]) + varint(n >> 7) if n > 127 else bytes([n])
at = 2  # after the two version bytes, which are below 128
end = at
while b[end] & 128: end += 1
print((b[:at] + varint(int(sys.argv[2])) + b[end + 1:]).hex())
PY
  )
  d submit_block "[\"$t\"]" | jq -e '.result.status == "OK"' >/dev/null || fail "the later block"
  same state
}

# <node> [node it connects to]; without one: offline
start() {
  local n=$1 at peer=--offline
  at=$(rpc_port "$n")
  [ -n "${2:-}" ] && peer="--add-exclusive-node=127.0.0.1:$(($(rpc_port "$2") + 1))"
  "$BIN/monerod" --regtest --keep-fakechain --fixed-difficulty 1 --data-dir "$DATA/chain$n" --non-interactive "$peer" \
    --rpc-bind-port "$at" --p2p-bind-port $((at + 1)) --p2p-bind-ip 127.0.0.1 --no-zmq --no-igd --allow-local-ip --hide-my-port \
    --check-updates disabled \
    --max-connections-per-ip 10 --pq-require-zk --pq-verifier "$ZK/pq-verify" --pq-migration-delay 1800 \
    --log-file "$DATA/monerod$n.log" >"$DATA/stdout$n.log" 2>&1 &
  PIDS[$n]=$!
  for _ in $(seq 120); do
    curl -sf "http://127.0.0.1:$at/get_info" >/dev/null 2>&1 && return 0
    kill -0 "${PIDS[$n]}" 2>/dev/null || { tail -20 "$DATA/stdout$n.log"; fail "monerod $n exited"; }
    sleep 1
  done
  fail "monerod $n did not start"
}
stop() { kill "${PIDS[$1]}"; wait "${PIDS[$1]}" || true; unset "PIDS[$1]"; }
late_node() {
  local t
  t=$(date +%s%N)
  start 3 2
  same state
  ok "a new node got $(info height) blocks with $(info block_items) items from node 2, and checked every proof, in $(( ($(date +%s%N) - t) / 1000000000 )) s"
}

# name, then the command; output in $DATA/<name>.out, peak RAM in $DATA/<name>.time
timed() {
  local name=$1; shift
  # time runs programs, not shell functions: expand pqw here
  if [ "$1" = pqw ]; then set -- "$ZK/pq-wallet" "$DATA/$2.json" "${@:3}" --daemon "$D" --mode "$MODE"; fi
  /usr/bin/time -v "$@" > "$DATA/$name.out" 2> "$DATA/$name.time" || { tail -30 "$DATA/$name.time"; cat "$DATA/$name.out"; fail "$name"; }
}
peak() { awk -F': ' '/Maximum resident/{printf "%.1f", $2/1048576}' "$DATA/$1.time"; }
mig_rows() { # name, label: one row per proof (batch line) of pq-wallet migrate
  local m n
  while read -r m; do
    n=$(sed -n 's/^batch: \([0-9]*\) migrations.*/\1/p' <<<"$m")
    row "$2, $n in one proof" "$(sed -n 's/.*cycles \([0-9]*\).*/\1/p' <<<"$m")" - \
      "$(sed -n 's/.*prove_ms \([0-9]*\).*/\1/p' <<<"$m" | awk '{printf "%.1f", $1/1000}')" "$(peak "$1")" \
      "$(sed -n 's/.*proof_bytes \([0-9]*\).*/\1/p' <<<"$m")" "$(sed -n 's/.*raw_bytes \([0-9]*\).*/\1/p' <<<"$m")"
  done < <(grep '^batch: ' "$DATA/$1.out")
}
tx_row() { # name
  local t
  t=$(cat "$DATA/$1.out")
  row "PQ transfer, $(sed -n 's/^transfer: \([0-9]*\) in, \([0-9]*\) out.*/\1 in -> \2 out/p' <<<"$t")" "$(g cycles "$t")" - \
    "$(g prove_ms "$t" | awk '{printf "%.1f", $1/1000}')" "$(peak "$1")" "$(g proof_bytes "$t")" "$(g raw_bytes "$t")"
}

{
  echo "PQ proof of concept, migration proofs: $MODE, $(date -u +%F), $(nproc) CPUs, $(free -g | awk '/Mem/{print $2}') GB RAM"
  echo
} > "$RESULTS"
row "proof" "cycles" "exec ms" "prove s" "peak GB" "proof (zstd)" "raw bytes"

start 1
# the patched default wallet (no --legacy-seed): new seeds are wallet2_electrum_hashed
"$BIN/monero-wallet-rpc" --daemon-address 127.0.0.1:$P --trusted-daemon --allow-mismatched-daemon-version \
  --rpc-bind-port $WP --disable-rpc-login --wallet-dir "$DATA" --log-file "$DATA/wallet.log" >"$DATA/wallet.out" 2>&1 &
WPID=$!
for _ in $(seq 60); do
  curl -sf "http://127.0.0.1:$WP/json_rpc" -d '{"jsonrpc":"2.0","id":0,"method":"get_version"}' >/dev/null 2>&1 && break
  sleep 1
done

# legacy wallets: H made by the default wallet; F and X legacy (wallet2_electrum); one for each other scheme
w create_wallet '{"filename":"h","password":"","language":"English"}' >/dev/null
H_ADDR=$(w get_address '{"account_index":0}' | jq -r '.result.address')
H_SUB=$(w create_address '{"account_index":0}' | jq -r '.result.address')
H_SEED=$(w query_key '{"key_type":"mnemonic"}' | jq -r '.result.key')
w close_wallet '{}' >/dev/null
w create_wallet '{"filename":"s","password":"","language":"English"}' >/dev/null
S_ADDR=$(w get_address '{"account_index":0}' | jq -r '.result.address')
S_SEED=$(w query_key '{"key_type":"mnemonic"}' | jq -r '.result.key')
w close_wallet '{}' >/dev/null
F=$("$BIN/pq-wallet-seed" wallet2_electrum)
X=$("$BIN/pq-wallet-seed" wallet2_electrum)
d generateblocks "{\"amount_of_blocks\":2,\"wallet_address\":\"$(g address "$F")\"}" >/dev/null
declare -A SK
for s in polyseed cake trezor mymonero ledger; do
  SK[$s]=$("$ZK/pq-keygen" "$s")
  d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "${SK[$s]}")\"}" >/dev/null
done
d generateblocks "{\"amount_of_blocks\":100,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
# F pays H's main address and H's subaddress: RingCT outputs, the subaddress one with an additional tx key
w generate_from_keys "{\"filename\":\"f\",\"address\":\"$(g address "$F")\",\"spendkey\":\"$(g sk_spend "$F")\",\"viewkey\":\"$(g sk_view "$F")\",\"password\":\"\",\"restore_height\":0}" >/dev/null
w refresh '{}' >/dev/null
R=$(w transfer "{\"destinations\":[{\"amount\":3000000000000,\"address\":\"$H_ADDR\"},{\"amount\":2000000000000,\"address\":\"$H_SUB\"},{\"amount\":1210000000000,\"address\":\"$S_ADDR\"}],\"priority\":0}")
jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "legacy transfer"; }
w close_wallet '{}' >/dev/null
d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
ok "regtest chain: default-wallet RingCT outputs, legacy outputs, a coinbase for each seed scheme"

# S got 1.21 XMR and pays itself round amounts with today's wallet: 1 and 0.2, as the fee does not leave 0.01 whole
d generateblocks "{\"amount_of_blocks\":10,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
w open_wallet '{"filename":"s","password":""}' >/dev/null
w refresh '{}' >/dev/null
pqw sam new >/dev/null
R=$(pqw sam split --wallet-rpc "http://127.0.0.1:$WP" --dry-run)
[ "$(g pieces "$R")" = "1 0.2" ] && ! grep -q '^sent' <<<"$R" || { echo "$R"; fail "the split shown"; }
R=$(pqw sam split --wallet-rpc "http://127.0.0.1:$WP")
[ "$(g pieces "$R")" = "1 0.2" ] && [ "$(grep -c '^sent' <<<"$R")" = 1 ] || { echo "$R"; fail "split"; }
w close_wallet '{}' >/dev/null
d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
[ "$(d pq_build_witness "{\"path\":\"seed\",\"seed\":\"$S_SEED\"}" | jq -c '[.result.migrations[] | select(.accepted) | .amount] | sort | .[1:]')" \
  = '[200000000000,1000000000000]' ] || fail "the pieces are not on the chain"
ok "split: 1.21 XMR paid to itself as 1 and 0.2, what is left stays behind"

if (d pq_migrate "{\"path\":\"seed\",\"seed\":\"$H_SEED\"}" | jq -e 'has("error")' >/dev/null); then
  ok "transparent pq_migrate refused (--pq-require-zk)"
else
  fail "transparent pq_migrate accepted with --pq-require-zk"
fi

# every scheme of equation 8 in the guest: the cycles of a seed-path migration (execution only)
for s in polyseed cake trezor mymonero ledger; do
  K=${SK[$s]}
  R=$(d pq_build_witness "{\"path\":\"seed\",\"scheme\":\"$s\",\"seed_derived\":\"$(g seed_derived "$K")\",\"spend_secret_key\":\"$(g sk_spend "$K")\",\"view_secret_key\":\"$(g sk_view "$K")\"}")
  jq -j '.result.migrations[0].witness_json // empty' <<<"$R" > "$DATA/$s.json"
  [ -s "$DATA/$s.json" ] || { jq -c '.result.migrations[0] | del(.witness_json)' <<<"$R" 2>/dev/null || echo "$R"; fail "no $s witness"; }
done
# side by side, one for every four CPUs
JOBS=$(($(nproc) / 4))
printf '%s\n' polyseed cake trezor mymonero ledger |
  xargs -P $((JOBS > 0 ? JOBS : 1)) -I{} sh -c '"$1/pq-exec" "$2/$3.json" > "$2/$3.exec"' - "$ZK" "$DATA" {} || fail "pq-exec"
for s in polyseed cake trezor mymonero ledger; do
  E=$(cat "$DATA/$s.exec")
  [ -n "$(g cycles "$E")" ] || fail "pq-exec $s"
  row "path 3 seed, $s, coinbase (execute only)" "$(g cycles "$E")" "$(g execute_ms "$E")" - - - -
done
ok "every seed scheme of equation 8 holds in the guest"
if [ "${PQ_ZK_QUICK:-0}" = 1 ]; then
  ok "quick run (PQ_ZK_QUICK=1): stops before proving, which needs 20-70 GB of RAM"
  exit 0
fi

stop 1
start 1 2
start 2 1
same state
# node 1 had the longer chain; after a block from node 2 it takes itself for synchronized
mine
for n in 1 2; do
  for _ in $(seq 600); do [ "$(curl -sf "http://127.0.0.1:$(rpc_port $n)/get_info" | jq .synchronized)" = true ] && continue 2; sleep 0.1; done
  fail "node $n is not synchronized"
done
ok "a second node has the same chain"

pqw alice new > "$DATA/alice.addr"
pqw bob new > "$DATA/bob.addr"
ALICE=$(g address "$(cat "$DATA/alice.addr")")
BOB=$(g address "$(cat "$DATA/bob.addr")")

# path 3 with the default wallet's 25 words: both RingCT outputs, migrated at once
echo "proving the seed-path migrations of the default wallet..."
timed mig_seed pqw alice migrate --words "$H_SEED" --save-request "$DATA/mig_seed.req"
[ "$(grep -c '^migration .*in_pool' "$DATA/mig_seed.out")" = 2 ] || { cat "$DATA/mig_seed.out"; fail "seed migrations"; }
[ "$(info pool_items)" = 1 ] && [ "$(info migrated)" = 0 ] && [ "$(bal alice)" = 0 ] || fail "migrated before a block"
mine
[ "$(info pool_items)" = 0 ] && [ "$(info migrated)" = 2 ] && [ "$(bal alice)" = 5000000000000 ] || fail "not migrated by the block"
mig_rows mig_seed "path 3 seed (default wallet), RingCT"
ok "path 3: the default wallet's RingCT outputs (main address, subaddress) migrated by STARK, with the next block"

# the turnstile: the amounts shown are counted, and have to be the ones in the proof
[ "$(jq '[.params.amounts[].amount] | sort' -c "$DATA/mig_seed.req")" = '[2000000000000,3000000000000]' ] || fail "amounts shown"
[ "$(d pq_migration_info '{}' | jq -r '.result.migrated_amount')" = 5000000000000 ] || fail "turnstile count"
jq -c '.params.amounts[0].amount += 1' "$DATA/mig_seed.req" > "$DATA/mig_more.req"
R=$(dfile "$DATA/mig_more.req")
[ "$(jq -r '.result.migrations[0].reason' <<<"$R")" = "the amount shown is not the one in the proof" ] \
  && [ "$(jq -r '.result.migrations[1].reason' <<<"$R")" = "already migrated" ] || { echo "$R" | head -c 800; fail "a changed amount"; }
jq -c 'del(.params.amounts)' "$DATA/mig_seed.req" > "$DATA/mig_hidden.req"
R=$(dfile "$DATA/mig_hidden.req")
jq -e '.error.message | test("amount of every migration")' <<<"$R" >/dev/null || { echo "$R" | head -c 800; fail "a migration that hides its amount"; }
ok "turnstile: 5 XMR counted; a changed amount and a hidden one refused"

# the pieces: one proof each, at random times, and what is not a round amount stays behind
echo "proving the pieces..."
timed mig_pieces pqw sam migrate --words "$S_SEED" --pieces --mean-delay 1
mine
[ "$(grep -c '^batch: 1 migrations' "$DATA/mig_pieces.out")" = 2 ] && [ "$(grep -c '^piece .* in [0-9]* s$' "$DATA/mig_pieces.out")" = 2 ] \
  && [ "$(grep -c '^skipped .*not a round amount' "$DATA/mig_pieces.out")" = 1 ] || { cat "$DATA/mig_pieces.out"; fail "pieces"; }
[ "$(bal sam)" = 1200000000000 ] || fail "Sam's balance is not the two pieces"
[ "$(d pq_migration_info '{}' | jq -r '.result.migrated_amount')" = 6200000000000 ] || fail "turnstile count of the pieces"
ok "pieces: 1 and 0.2 XMR migrated on their own, 1.2 XMR in the new wallet"

for s in polyseed cake; do
  echo "proving the $s migration..."
  timed "mig_$s" pqw alice migrate --scheme "$s" --seed-derived "$(g seed_derived "${SK[$s]}")"
  grep -q '^migration .*in_pool' "$DATA/mig_$s.out" || { cat "$DATA/mig_$s.out"; fail "$s migration"; }
  mig_rows "mig_$s" "path 3 seed, $s, coinbase"
done
mine
[ "$(info migrated)" = 6 ] || fail "polyseed and cake were not migrated by the block"
ok "path 3: polyseed (PBKDF2-HMAC-SHA256) and cake (secp256k1) seeds migrated by STARK"

# paths 2 and 1 for two of F's outputs, to Bob: they wait for the delay
F_KIS=$(d pq_build_witness "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$(g sk_spend "$F")\",\"view_secret_key\":\"$(g sk_view "$F")\"}" \
  | jq -r '[.result.migrations[] | select(.accepted) | .key_image] | join(" ")')
read -r KI1 KI2 _ <<<"$F_KIS"
[ -n "${KI2:-}" ] || fail "F has fewer than two unspent outputs"
echo "proving the key-path migrations..."
timed mig_keys pqw bob migrate --keys "$(g sk_spend "$F")" "$(g sk_view "$F")" --only "$KI1"
timed mig_spend pqw bob migrate --spend-key "$(g sk_spend "$F")" "$(g sk_view "$F")" --only "$KI2"
grep -q 'in_pool' "$DATA/mig_keys.out" && grep -q 'in_pool' "$DATA/mig_spend.out" || { cat "$DATA"/mig_keys.out "$DATA"/mig_spend.out; fail "key paths not in the pool"; }
mine
[ "$(d pq_migration_status "{\"key_images\":[\"$KI1\",\"$KI2\"]}" | jq -r '[.result.statuses[].status] | join(" ")')" = "waiting waiting" ] || fail "key paths not waiting"
mig_rows mig_keys "path 2 spend + view key"
mig_rows mig_spend "path 1 spend key"
[ "$(bal bob)" = 0 ] || fail "waiting migrations are spendable already"
later $(( $(info time) + 1801 ))
[ "$(g unspent_outputs "$(pqw bob balance)")" = 2 ] || fail "the delay did not end the wait"
ok "paths 2 and 1: waiting, then migrated after the delay"

# batching: 8 of X's coinbase outputs (path 2) in one proof, to Carol
X_KIS=$(d pq_build_witness "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$(g sk_spend "$X")\",\"view_secret_key\":\"$(g sk_view "$X")\"}" \
  | jq -r '[.result.migrations[] | select(.accepted) | .key_image][0:8] | join(",")')
[ "$(tr ',' '\n' <<<"$X_KIS" | grep -c .)" = 8 ] || fail "X has fewer than 8 unspent outputs"
pqw carol new >/dev/null
echo "proving 8 migrations in one proof..."
timed mig_batch8 pqw carol migrate --keys "$(g sk_spend "$X")" "$(g sk_view "$X")" --only "$X_KIS"
[ "$(grep -c '^migration .*in_pool' "$DATA/mig_batch8.out")" = 8 ] || { cat "$DATA/mig_batch8.out"; fail "batch of 8"; }
mig_rows mig_batch8 "path 2 spend + view key"
ok "8 legacy outputs migrated by one STARK"

# the legacy outputs are frozen: H cannot spend them on the legacy chain any more
# (10 blocks first, so the wallet sees them unlocked and the daemon is what refuses)
mine 10
[ "$(d pq_migration_status "{\"key_images\":[\"${X_KIS//,/\",\"}\"]}" | jq '[.result.statuses[] | select(.status == "waiting")] | length')" = 8 ] || fail "the batch of 8 is not waiting"
w restore_deterministic_wallet "{\"filename\":\"h2\",\"password\":\"\",\"seed\":\"$H_SEED\",\"restore_height\":0}" >/dev/null
w refresh '{}' >/dev/null
R=$(w transfer "{\"destinations\":[{\"amount\":1000000000000,\"address\":\"$(g address "$X")\"}],\"priority\":0}")
jq -e '.error.message | test("rejected by daemon")' <<<"$R" >/dev/null || { echo "$R"; fail "a migrated output was spent on the legacy chain"; }
w close_wallet '{}' >/dev/null
kill "$WPID"; wait "$WPID" || true; WPID=
ok "legacy spend of migrated outputs rejected"

# PQ transfer 1: Alice -> Bob, 4 XMR from two inputs, fee 0.01 XMR
A0=$(bal alice)
B0=$(bal bob)
echo "proving PQ transfer 1..."
timed tx1 pqw alice transfer "$BOB" 4000000000000 --fee 10000000000
tx_row tx1
[ "$(bal bob)" = "$B0" ] && [ "$(info pool_items)" = 1 ] || fail "transfer 1 before a block"
mine
A1=$(bal alice)
[ "$A1" = $(( A0 - 4010000000000 )) ] || fail "Alice's balance after transfer 1: $A1"
[ "$(bal bob)" = $(( B0 + 4000000000000 )) ] || fail "Bob did not receive transfer 1"
ok "PQ transfer 1: Alice paid Bob 4 XMR; both wallets found their outputs by the notes"

# PQ transfer 2: Bob -> Alice, 1 XMR; keep the request
echo "proving PQ transfer 2..."
timed tx2 pqw bob transfer "$ALICE" 1000000000000 --save-request "$DATA/tx2.req"
tx_row tx2
mine
[ "$(bal alice)" = $(( A1 + 1000000000000 )) ] || fail "Alice did not receive transfer 2"
ok "PQ transfer 2: Bob paid Alice 1 XMR"

R=$(dfile "$DATA/tx2.req")
jq -e '.result.accepted == false' <<<"$R" >/dev/null || { echo "$R" | head -c 500; fail "a replayed transfer was accepted"; }
ok "the same transfer again: refused ($(jq -r '.result.reason' <<<"$R" | cut -c1-40)...)"

# the block with transfer 2 undone: Alice's new output goes, the transfer waits in the pool again
[ "$(info pq_transfers)" = 2 ] || fail "info pq_transfers"
pop 1
[ "$(info pq_transfers)" = 1 ] && [ "$(info pool_items)" = 1 ] || fail "after undoing the block"
[ "$(bal alice)" = "$A1" ] || fail "Alice's wallet did not follow the undone block"
ok "the block with transfer 2 undone: the transfer is back in the pool, the wallet scans again"

# the proof of transfer 2 with one note changed: refused (the proof commits to the notes)
jq -c '.params.notes[0] |= (if .[0:2] == "00" then "01" else "00" end) + .[2:]' "$DATA/tx2.req" > "$DATA/tx2-bad.req"
R=$(dfile "$DATA/tx2-bad.req")
jq -e '(.result.accepted == false) and (.result.reason | test("notes do not match"))' <<<"$R" >/dev/null || { echo "$R" | head -c 500; fail "a transfer with a changed note was accepted"; }
ok "the transfer with a changed note: refused"

mine
[ "$(info pq_transfers)" = 2 ] && [ "$(bal alice)" = $(( A1 + 1000000000000 )) ] || fail "transfer 2 in the next block"
ok "the next block has transfer 2 again"

# one proof for many (what a block producer would do): two PQ transfers to Carol and the migration of two more of
# X's outputs to Dave, each proved and saved, not submitted; then pq-aggregate proves all three in one STARK
# (an aggregate takes SP1 proofs, so its transfers and its migration are made with SP1; recursion replaces this)
CAROL=$(g address "$(pqw carol address)")
pqw dave new >/dev/null
C0=$(bal carol)
A2=$(bal alice)
B2=$(bal bob)
echo "proving 3 proofs for one aggregate..."
timed agg_tx1 pqw alice transfer "$CAROL" 1000000000000 --save-request "$DATA/agg1.req" --no-submit --transfer-mode compressed
timed agg_tx2 pqw bob transfer "$CAROL" 2000000000000 --save-request "$DATA/agg2.req" --no-submit --transfer-mode compressed
X2_KIS=$(d pq_build_witness "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$(g sk_spend "$X")\",\"view_secret_key\":\"$(g sk_view "$X")\"}" \
  | jq -r --arg used "$X_KIS" '($used | split(",")) as $u
      | [.result.migrations[] | select(.accepted) | .key_image | select(IN($u[]) | not)][0:2] | join(",")')
[ "$(tr ',' '\n' <<<"$X2_KIS" | grep -c .)" = 2 ] || fail "X has no 2 outputs left that are not migrated yet"
MODE=compressed timed agg_mig pqw dave migrate --keys "$(g sk_spend "$X")" "$(g sk_view "$X")" --only "$X2_KIS" --save-request "$DATA/agg3.req" --no-submit
[ "$(bal carol)" = "$C0" ] && [ "$(bal alice)" = "$A2" ] || fail "a saved (not submitted) proof changed a balance"
# PQ_KEEP_REQUESTS=<dir>: keep the saved requests (bench/agg-scaling.sh aggregates copies of one)
[ -n "${PQ_KEEP_REQUESTS:-}" ] && cp "$DATA"/agg[123].req "$PQ_KEEP_REQUESTS"/
echo "proving the aggregate..."
timed agg "$ZK/pq-aggregate" "$DATA/agg.req" "$DATA/agg1.req" "$DATA/agg2.req" "$DATA/agg3.req"
AG=$(cat "$DATA/agg.out")
row "aggregate: 2 transfers + 1 migration proof" "$(g cycles "$AG")" - "$(g prove_ms "$AG" | awk '{printf "%.1f", $1/1000}')" \
  "$(peak agg)" "$(g proof_bytes "$AG")" "$(g raw_bytes "$AG")"
INNER_BYTES=$(g inner_proof_bytes "$AG")
# one note changed: the whole aggregate is refused, as it goes into a block whole or not at all
jq -c '.params.items[0].notes[0] |= (if .[0:2] == "00" then "01" else "00" end) + .[2:]' "$DATA/agg.req" > "$DATA/agg-bad.req"
R=$(dfile "$DATA/agg-bad.req")
[ "$(jq '[.result.results[] | select(.accepted)] | length' <<<"$R")" = 0 ] || { echo "$R" | head -c 800; fail "aggregate with a changed note"; }
R=$(dfile "$DATA/agg.req")
[ "$(jq '[.result.results[] | select(.accepted)] | length' <<<"$R")" = 3 ] || { jq -c '.result.results[] | {kind, accepted, reason, why: [.migrations[]?.reason]}' <<<"$R"; fail "aggregate refused"; }
AGG_VERIFY_MS=$(jq '.result.verify_ms' <<<"$R")
mine
[ "$(bal carol)" = $(( C0 + 3000000000000 )) ] || fail "Carol did not receive the aggregated transfers"
[ "$(bal alice)" = $(( A2 - 1000000000000 )) ] && [ "$(bal bob)" = $(( B2 - 2000000000000 )) ] || fail "payers after the aggregate"
[ "$(d pq_migration_status "{\"key_images\":[\"${X2_KIS%%,*}\"]}" | jq -r '.result.statuses[0] | .status, (.amount > 0)' | xargs)" = "waiting true" ] || fail "aggregated migration"
ok "one aggregate STARK for 2 transfers and 2 migrations: all accepted, wallets found their outputs"
R=$(dfile "$DATA/agg.req")
[ "$(jq '[.result.results[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a replayed aggregate was accepted"
ok "the aggregate again, or with a changed note: refused"

# one proof per block with the dedicated STARK: two dedicated transfers to Carol, saved, then folded into one block
# proof (pq-block-aggregate, Plonky3 recursion) and sent as an aggregate; monerod checks it with pq-verify, which
# hands block proofs to pq-block-verify. Skipped when the block tools are not built.
A3=$(bal alice); B3=$(bal bob); C1=$(bal carol)
if [ -x "$ZK/pq-block-aggregate" ] && [ -x "$ZK/pq-block-verify" ]; then
  echo "proving 2 dedicated transfers for one block proof..."
  timed blk_tx1 pqw alice transfer "$CAROL" 500000000000 --save-request "$DATA/blk1.req" --no-submit
  timed blk_tx2 pqw bob transfer "$CAROL" 700000000000 --save-request "$DATA/blk2.req" --no-submit
  # a node makes the verifier for blocks of 2 transfers ahead of time; pq-block-verify never makes one itself
  timed blk_pin "$ZK/pq-block-verify" --make-pin 2 >/dev/null || fail "cannot make the pin for 2 transfers"
  echo "folding them into one block proof..."
  timed blk "$ZK/pq-block-aggregate" "$DATA/blk.req" "$DATA/blk1.req" "$DATA/blk2.req"
  BLK=$(cat "$DATA/blk.out")
  R=$(dfile "$DATA/blk.req")
  [ "$(jq '[.result.results[] | select(.accepted)] | length' <<<"$R")" = 2 ] || { echo "$R" | head -c 800; fail "block proof refused"; }
  BLK_VERIFY_MS=$(jq '.result.verify_ms' <<<"$R")
  mine
  [ "$(bal carol)" = $(( C1 + 1200000000000 )) ] || fail "Carol did not receive the transfers of the block proof"
  [ "$(bal alice)" = $(( A3 - 500000000000 )) ] && [ "$(bal bob)" = $(( B3 - 700000000000 )) ] || fail "payers after the block proof"
  R=$(dfile "$DATA/blk.req")
  [ "$(jq '[.result.results[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a replayed block proof was accepted"
  ok "one block proof for 2 dedicated transfers ($(g block_proof_bytes "$BLK" | awk '{print $1}') bytes, folded in $(g prove_ms "$BLK") ms): accepted, checked by monerod in ${BLK_VERIFY_MS} ms; replay refused"
  A3=$(( A3 - 500000000000 )); B3=$(( B3 - 700000000000 )); C1=$(( C1 + 1200000000000 ))

  late_node

  # pruning: two transfers in a block with their own proofs, then a block proof for them sent on its own
  # (pq_submit_cover); monerod drops their own proofs and keeps the block proof in their place
  echo "proving 2 transfers sent alone, then one block proof that covers them..."
  timed cov_tx1 pqw alice transfer "$CAROL" 300000000000 --save-request "$DATA/cov1.req"
  timed cov_tx2 pqw bob transfer "$CAROL" 400000000000 --save-request "$DATA/cov2.req"
  mine
  [ "$(bal carol)" = $(( C1 + 700000000000 )) ] || fail "Carol did not receive the transfers to cover"
  A3=$(( A3 - 300000000000 )); B3=$(( B3 - 400000000000 )); C1=$(( C1 + 700000000000 ))
  timed cov "$ZK/pq-block-aggregate" "$DATA/cov.req" "$DATA/cov1.req" "$DATA/cov2.req"
  jq -c '{jsonrpc:"2.0",id:0,method:"pq_submit_cover",params:{proof:.params.proof}}' "$DATA/cov.req" > "$DATA/cover.req"
  R=$(dfile "$DATA/cover.req")
  [ "$(jq '.result.covered' <<<"$R")" = 2 ] || { echo "$R" | head -c 800; fail "the cover was refused"; }
  BEFORE=$(jq '.result.store_bytes_before' <<<"$R"); AFTER=$(jq '.result.store_bytes_after' <<<"$R")
  # each transfer's own proof goes, and the block proof is kept once. With 2 transfers the block proof is the bigger:
  # it pays from 3 on
  P1=$(jq '.params.proof | length / 2' "$DATA/cov1.req"); P2=$(jq '.params.proof | length / 2' "$DATA/cov2.req")
  PB=$(jq '.params.proof | length / 2' "$DATA/cov.req")
  BUNDLE=$(jq '.result.bundle_bytes' <<<"$R")
  [ "$AFTER" = $(( BEFORE - P1 - P2 + BUNDLE )) ] || fail "the items are $AFTER bytes after the cover, not $(( BEFORE - P1 - P2 + BUNDLE )): the transfers' own proofs were not dropped"
  COVERED=2
  for n in "${!PIDS[@]}"; do
    for _ in $(seq 600); do [ "$(dn "$n" pq_migration_info '{}' | jq '.result.pq_covered')" = $COVERED ] && continue 2; sleep 0.1; done
    fail "node $n did not take the block proof"
  done
  [ "$(bal alice)" = "$A3" ] && [ "$(bal carol)" = "$C1" ] || fail "balances after the cover"
  R=$(dfile "$DATA/cover.req")
  jq -e '.error.message | test("already")' <<<"$R" >/dev/null || { echo "$R" | head -c 500; fail "the same cover was accepted twice"; }
  jq -c '{jsonrpc:"2.0",id:0,method:"pq_submit_cover",params:{proof:.params.proof}}' "$DATA/tx2.req" > "$DATA/cover-single.req"
  R=$(dfile "$DATA/cover-single.req")
  jq -e '.error.message | test("not a block proof")' <<<"$R" >/dev/null || { echo "$R" | head -c 500; fail "a transfer proof was taken as a cover"; }
  ok "pruning: a block proof ($PB bytes, $BUNDLE with the transfers) covers 2 transfers sent alone; their own proofs ($P1 + $P2 bytes) are gone on all ${#PIDS[@]} nodes; the same cover again and a transfer proof as a cover refused"
  # nobody has these two proofs any more
  stop 3
  rm -rf "$DATA/chain3"
  late_node
  [ "$(dn 3 pq_migration_info '{}' | jq '.result.pq_covered')" = $COVERED ] || fail "the new node does not have the block proof"
else
  late_node
  echo "skip: block proof (pq-block-aggregate and pq-block-verify not in $ZK)"
fi
I=$(d pq_migration_info '{}')
ZK_BEFORE=$(jq '.result.zk_migrations' <<<"$I")
TURNSTILE=$(jq -c '.result | [.migrated_amount, .waiting_amount]' <<<"$I")
TX_BEFORE=$(jq '.result.pq_transfers' <<<"$I")

# restart: the state comes from the chain's blocks and the items on disk, whose proofs were checked when they came
stop 1
start 1 2
t=$(date +%s%N)
I=$(d pq_migration_info '{}')
replay_ms=$(( ($(date +%s%N) - t) / 1000000 ))
[ "$(jq '.result.zk_migrations' <<<"$I")" = "$ZK_BEFORE" ] && [ "$(jq '.result.pq_transfers' <<<"$I")" = "$TX_BEFORE" ] || { echo "$I"; fail "replay"; }
[ "$(bal alice)" = "$A3" ] && [ "$(bal carol)" = "$C1" ] || fail "balances after the restart"
[ "$(jq -c '.result | [.migrated_amount, .waiting_amount]' <<<"$I")" = "$TURNSTILE" ] || fail "turnstile after the restart"
[ -z "${COVERED:-}" ] || [ "$(jq '.result.pq_covered' <<<"$I")" = "$COVERED" ] || fail "covered transfers after the restart"
same state
ok "restart: $ZK_BEFORE migrations, $TX_BEFORE transfers (${COVERED:-0} of them covered by a block proof), and an aggregate, the same as before, in ${replay_ms} ms"

VERIFY_MS=$(grep -o 'daemon_verify_ms [0-9]*' "$DATA/mig_seed.out" | head -1 | awk '{print $2}')
NOTE_BYTES=$(grep -o 'note_bytes [0-9]*' "$DATA/mig_seed.out" | head -1 | awk '{print $2}')
{
  echo
  echo "Compressed STARKs are hash-based, so post-quantum. A migration proof covers equations 1-11 with a Merkle path"
  echo "(depth 32) over all legacy outputs; a transfer proof covers Merkle paths over all PQ outputs, ownership, key"
  echo "images and the amount balance. A transfer carries one X-Wing ciphertext and 11 bytes per output (1,158 bytes for 2 outputs);"
  echo "a migration output has a 40-byte self-note (the default wallet's two: ${NOTE_BYTES} bytes), bound by the proof."
  echo "monerod checks a proof by running pq-verify (program start and check, verifying key cached): ${VERIFY_MS} ms."
  echo "Restart with $ZK_BEFORE migrations and $TX_BEFORE transfers in the chain: ${replay_ms} ms; the proofs are not checked again."
  echo "Aggregate: one proof checks 3 proofs (2 transfers, 1 migration of 2 outputs) inside SP1. The 3 proofs were"
  echo "${INNER_BYTES} bytes together; the aggregate is $(g proof_bytes "$AG") bytes. monerod checks it in ${AGG_VERIFY_MS} ms."
  echo "For comparison, a standard 1 in -> 2 out legacy tx is 1507 bytes; its RingCT signature takes about 50-60 ms"
  echo "to make and 10-13 ms to check (pq-bench, one thread)."
} >> "$RESULTS"
cat "$RESULTS"
echo "all PQ STARK tests passed"
