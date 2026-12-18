#!/bin/bash
# Poseidon2 against BLAKE3 and BLAKE2s inside a STARK at the transaction proof's 128-bit settings
# (pq-zk/p3-transfer/examples/hash_cost.rs), on one thread and on every core. Results in /root/out.
set -u
OUT=/root/out; mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
step machine; lscpu | grep -E "Model name|^CPU\(s\)"
step tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential pkg-config curl ca-certificates >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
step build
cd /root && tar xzf src.tar.gz && cd pq-zk/p3-transfer && RUSTFLAGS="-C target-cpu=native" cargo build -q --release --features d8 --example hash_cost || echo "build FAILED"
for n in 256 1024 4096; do
  step "$n hashes, one thread"; RAYON_NUM_THREADS=1 ./target/release/examples/hash_cost $n | tee -a $OUT/results.txt
  step "$n hashes, all cores"; ./target/release/examples/hash_cost $n | tee -a $OUT/results.txt
done
step DONE
touch "$OUT/DONE"
(sleep 300; ID=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_ID=//p'); KEY=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_API_KEY=//p'); curl -s -X DELETE -H "Authorization: Bearer $KEY" "https://console.vast.ai/api/v0/instances/$ID/") &
