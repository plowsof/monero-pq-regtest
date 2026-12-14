#!/usr/bin/env bash
# Peak RAM against prove time for SP1 settings: proves the same two migrations (path 2, and a polyseed seed, the
# heaviest) under each profile, checks each proof with pq-verify, and writes one row per run.
#
# usage: bench/ram-sweep.sh <dir with monerod> <dir with pq-prove, pq-verify, pq-keygen> <results file> [cpus]
#   cpus: run the provers on CPUs 0..cpus-1 only (taskset), to see a smaller machine's times
set -euo pipefail

BIN=$(cd "$1" && pwd)
ZK=$(cd "$2" && pwd)
RESULTS=$3
CPUS=${4:-}
DATA=$(mktemp -d)
P=28931
D=http://127.0.0.1:$P
PID=
trap '[ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$DATA"' EXIT
d() {
  curl -sf "$D/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}"
}
g() { sed -n "s/^$1: //p" <<<"$2"; }

"$BIN/monerod" --regtest --keep-fakechain --offline --fixed-difficulty 1 --data-dir "$DATA/chain" --non-interactive \
  --rpc-bind-port $P --p2p-bind-port $((P + 1)) --zmq-rpc-bind-port $((P + 2)) --no-igd \
  --pq-migration-delay 3600 --log-file "$DATA/monerod.log" >"$DATA/stdout.log" 2>&1 &
PID=$!
for _ in $(seq 120); do curl -sf "$D/get_info" >/dev/null 2>&1 && break; sleep 1; done

K2=$("$BIN/pq-wallet-seed" wallet2_electrum)
KP=$("$ZK/pq-keygen" polyseed)
d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "$K2")\"}" >/dev/null
d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "$KP")\"}" >/dev/null
d pq_build_witness "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$(g sk_spend "$K2")\",\"view_secret_key\":\"$(g sk_view "$K2")\"}" \
  | jq -r '.result.migrations[0].witness_json' > "$DATA/path2.json"
d pq_build_witness "{\"path\":\"seed\",\"scheme\":\"polyseed\",\"seed_derived\":\"$(g seed_derived "$KP")\",\"spend_secret_key\":\"$(g sk_spend "$KP")\",\"view_secret_key\":\"$(g sk_view "$KP")\"}" \
  | jq -r '.result.migrations[0].witness_json' > "$DATA/polyseed.json"
[ -s "$DATA/path2.json" ] && [ -s "$DATA/polyseed.json" ] || { echo "no witnesses"; exit 1; }

ALL_ONE="SP1_WORKER_NUM_CORE_WORKERS=1 SP1_WORKER_CORE_BUFFER_SIZE=1 SP1_WORKER_NUM_SPLICING_WORKERS=1
SP1_WORKER_SPLICING_BUFFER_SIZE=1 SP1_WORKER_NUM_SETUP_WORKERS=1 SP1_WORKER_SETUP_BUFFER_SIZE=1
SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS=1 SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS=1 SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=1 SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=1
SP1_WORKER_NUM_DEFERRED_WORKERS=1 SP1_WORKER_DEFERRED_BUFFER_SIZE=1"
TWO="SP1_WORKER_NUM_CORE_WORKERS=2 SP1_WORKER_CORE_BUFFER_SIZE=2 SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=2
SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=2 SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS=2
SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE=2 SP1_WORKER_NUM_DEFERRED_WORKERS=2"
# name|settings (ELEMENT_THRESHOLD: default 2^28+2^27 trace cells a shard; smaller = more, smaller shards)
PROFILES=(
  "default|"
  "2 workers|$TWO"
  "1 worker|$ALL_ONE"
  "1 worker, shards 1/2|$ALL_ONE ELEMENT_THRESHOLD=$(((1 << 27) + (1 << 26))) HEIGHT_THRESHOLD=$((1 << 21))"
  "1 worker, shards 1/4|$ALL_ONE ELEMENT_THRESHOLD=$(((1 << 26) + (1 << 25))) HEIGHT_THRESHOLD=$((1 << 20))"
  "1 worker, shards 1/8|$ALL_ONE ELEMENT_THRESHOLD=$(((1 << 25) + (1 << 24))) HEIGHT_THRESHOLD=$((1 << 19))"
)

{
  echo "SP1 settings: peak RAM against prove time, $(date -u +%F), $(nproc) CPUs${CPUS:+ (provers on $CPUS)}, $(free -g | awk '/Mem/{print $2}') GB RAM"
  echo
  printf '%-24s %-10s %9s %9s %8s %s\n' profile witness "prove s" "total s" "peak GB" verify
} > "$RESULTS"
PIN=()
[ -n "$CPUS" ] && PIN=(taskset -c "0-$((CPUS - 1))")
for p in "${PROFILES[@]}"; do
  name=${p%%|*}
  for w in path2 polyseed; do
    start=$(date +%s)
    # shellcheck disable=SC2086
    if env ${p#*|} "${PIN[@]}" /usr/bin/time -v "$ZK/pq-prove" "$DATA/$w.json" "$DATA/proof" compressed \
        > "$DATA/out" 2> "$DATA/time"; then
      total=$(( $(date +%s) - start ))
      prove=$(g prove_ms "$(cat "$DATA/out")" | awk '{printf "%.1f", $1/1000}')
      peak=$(awk -F': ' '/Maximum resident/{printf "%.1f", $2/1048576}' "$DATA/time")
      v=$("$ZK/pq-verify" "$DATA/proof" 2>/dev/null | cut -c1-3)
    else
      total=$(( $(date +%s) - start )); prove=failed
      peak=$(awk -F': ' '/Maximum resident/{printf "%.1f", $2/1048576}' "$DATA/time"); v=-
      tail -5 "$DATA/time" >&2
    fi
    printf '%-24s %-10s %9s %9s %8s %s\n' "$name" "$w" "$prove" "$total" "$peak" "$v" >> "$RESULTS"
    tail -1 "$RESULTS"
  done
done
