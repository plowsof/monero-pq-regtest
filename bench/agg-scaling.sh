#!/usr/bin/env bash
# What one proof per block costs the block producer: pq-aggregate over n copies of one saved request (a PQ transfer
# proof), for growing n, timed with peak RAM, and checked with pq-verify. A block at today's mainnet volume holds
# about 42 transactions (30,347 a day, 720 blocks a day); the producer has about 120 s a block.
#
# usage: bench/agg-scaling.sh <dir with pq-aggregate, pq-verify> <request.json> <results file> [n...]
set -euo pipefail

ZK=$(cd "$1" && pwd)
REQ=$2
RESULTS=$3
shift 3
NS=("$@")
[ ${#NS[@]} -gt 0 ] || NS=(1 4 16 42 100)
DATA=$(mktemp -d)
trap 'rm -rf "$DATA"' EXIT

ONE="SP1_WORKER_NUM_CORE_WORKERS=1 SP1_WORKER_CORE_BUFFER_SIZE=1 SP1_WORKER_NUM_SPLICING_WORKERS=1
SP1_WORKER_SPLICING_BUFFER_SIZE=1 SP1_WORKER_NUM_SETUP_WORKERS=1 SP1_WORKER_SETUP_BUFFER_SIZE=1
SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS=1 SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS=1 SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=1 SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=1
SP1_WORKER_NUM_DEFERRED_WORKERS=1 SP1_WORKER_DEFERRED_BUFFER_SIZE=1"
g() { sed -n "s/^$1: //p" "$2"; }
{
  echo "One proof per block: pq-aggregate over n transfer proofs, $(date -u +%F), $(nproc) CPUs, $(free -g | awk '/Mem/{print $2}') GB RAM"
  echo
  printf '%-10s %5s %10s %9s %8s %12s %10s %s\n' settings n cycles "prove s" "peak GB" "proof bytes" "verify ms" check
} > "$RESULTS"

run() { # settings name, env, n
  local name=$1 settings=$2 n=$3 args=() v
  for _ in $(seq "$n"); do args+=("$REQ"); done
  # shellcheck disable=SC2086
  if env $settings /usr/bin/time -v "$ZK/pq-aggregate" "$DATA/agg.json" "${args[@]}" > "$DATA/out" 2> "$DATA/time"; then
    jq -r '.params.proof' "$DATA/agg.json" | tr -d '\n' | tr a-f A-F | basenc --base16 -d > "$DATA/agg.proof"
    v=$("$ZK/pq-verify" "$DATA/agg.proof" 2>/dev/null | tail -1)
    printf '%-10s %5s %10s %9s %8s %12s %10s %s\n' "$name" "$n" "$(g cycles "$DATA/out")" \
      "$(g prove_ms "$DATA/out" | awk '{printf "%.1f", $1/1000}')" \
      "$(awk -F': ' '/Maximum resident/{printf "%.1f", $2/1048576}' "$DATA/time")" \
      "$(g proof_bytes "$DATA/out")" "$(awk '{print $NF}' <<<"$v")" "$(awk '{print $1, $2}' <<<"$v")" >> "$RESULTS"
  else
    printf '%-10s %5s %s\n' "$name" "$n" "failed: $(tail -3 "$DATA/time" | tr '\n' ' ')" >> "$RESULTS"
  fi
  tail -1 "$RESULTS"
}

for n in "${NS[@]}"; do run default "" "$n"; done
run "1 worker" "$ONE" 42
