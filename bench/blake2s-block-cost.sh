#!/bin/bash
# What a block proof costs per BLAKE2s transaction proof, no Poseidon anywhere
# (pq-zk/p3-transfer/examples/blake2s_block_cost.rs). Results in /root/out.
set -u
OUT=/root/out; mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
run() { /usr/bin/time -f "peak memory %M KB, wall %e s" ./target/release/examples/blake2s_block_cost 2>&1 | tee -a $OUT/results.txt; }
step machine; lscpu | grep -E "Model name|^CPU\(s\)"; free -g | head -2
step tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential pkg-config curl ca-certificates time >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
step build
cd /root && tar xzf src.tar.gz && cd pq-zk/p3-transfer && RUSTFLAGS="-C target-cpu=native" cargo build -q --release --features d8 --example blake2s_block_cost || echo "build FAILED"
step "blowup 16, 58 queries"; echo "## blowup 16, 58 queries, all cores" >> $OUT/results.txt; TXS="1 2 4" run
step "blowup 8, 77 queries"; echo "## blowup 8, 77 queries, all cores" >> $OUT/results.txt; TXS="1 2 4" LOG_BLOWUP=3 QUERIES=77 run
step "blowup 4, 114 queries"; echo "## blowup 4, 114 queries, all cores" >> $OUT/results.txt; TXS="1 2 4 8" LOG_BLOWUP=2 QUERIES=114 run
step "one thread"; echo "## blowup 16, 58 queries, one thread" >> $OUT/results.txt; RAYON_NUM_THREADS=1 TXS="1" run
step DONE
touch "$OUT/DONE"
(sleep 300; ID=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_ID=//p'); KEY=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_API_KEY=//p'); curl -s -X DELETE -H "Authorization: Bearer $KEY" "https://console.vast.ai/api/v0/instances/$ID/") &
