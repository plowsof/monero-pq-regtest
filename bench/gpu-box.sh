#!/bin/bash
# CPU (with and without the CPU's vector instructions) and GPU on one rented box: the block proof, the transfer proof,
# and the two steps a GPU port would move (LDE and Poseidon2 Merkle hashing).
# Upload src.tar.gz (pq-zk without target dirs) and this script to /root, then: nohup bash /root/gpu-box.sh &
# Results in /root/out; /root/out/DONE when finished. The box destroys itself CAP_H hours after it started
# (set in the onstart command) and 15 minutes after DONE.
set -u
OUT=/root/out
mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
destroy() {
	ID=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_ID=//p')
	KEY=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_API_KEY=//p')
	curl -s -X DELETE -H "Authorization: Bearer $KEY" "https://console.vast.ai/api/v0/instances/$ID/"
}

step machine
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
lscpu | grep -E "Model name|^CPU\(s\)|Thread"
for f in avx2 avx512f; do grep -q -w $f /proc/cpuinfo && echo "has $f" || echo "no $f"; done
free -g | head -2

step tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential pkg-config git curl ca-certificates cmake time >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
cd /root && tar xzf src.tar.gz && tar xzf /root/recursion.tar.gz -C /
curl -sSL -o icicle.tgz https://github.com/ingonyama-zk/icicle/releases/download/v4.0.0/icicle_4_0_0-ubuntu22-cuda122.tar.gz
mkdir -p /opt && tar xzf icicle.tgz -C /opt && ls /opt/icicle/lib/backend
export ICICLE_FRONTEND_INSTALL_DIR=/opt/icicle/lib ICICLE_BACKEND_INSTALL_DIR=/opt/icicle/lib/backend LD_LIBRARY_PATH=/opt/icicle/lib

NATIVE="-C target-cpu=native"
step build
(cd /root/pq-zk/gpu-bench && RUSTFLAGS="$NATIVE" cargo build -q --release --features icicle) || echo "gpu-bench build FAILED"
(cd /root/pq-zk/p3-transfer && RUSTFLAGS="$NATIVE" CARGO_TARGET_DIR=t-native cargo build -q --release --features d8 --example blowup &&
	CARGO_TARGET_DIR=t-plain cargo build -q --release --features d8 --example blowup) || echo "transfer build FAILED"
(cd /root/pq-zk/p3-block && RUSTFLAGS="$NATIVE" CARGO_TARGET_DIR=t-native cargo build -q --release --features d8 &&
	CARGO_TARGET_DIR=t-plain cargo build -q --release --features d8) || echo "block build FAILED"

T=/root/pq-zk/p3-transfer B=/root/pq-zk/p3-block G=/root/pq-zk/gpu-bench/target/release/pq-gpu-bench
step "transfer proof, one thread (wallet)"
for b in 16 64; do
	for v in plain native; do
		echo "-- $v"
		RAYON_NUM_THREADS=1 /usr/bin/time -f "  peak %M KB" $T/t-$v/release/examples/blowup $b
	done
done

step "block proof of 2 transfers, every thread"
for v in plain native; do
	echo "-- $v"
	/usr/bin/time -f "wall %e s, peak %M KB" timeout 1800 $B/t-$v/release/pq-p3-block 2
done

step "block proof of 42 transfers (a full block), every thread, one circuit at a time"
FOLD_SERIAL=1 /usr/bin/time -f "wall %e s, peak %M KB" timeout 2700 $B/t-native/release/pq-p3-block 42

step "LDE and Merkle hashing: CPU (Plonky3, native) vs GPU (ICICLE)"
for shape in "18 32 4" "17 64 4" "16 128 4" "18 32 6"; do
	echo "-- shape $shape"
	$G cpu $shape
	$G gpu $shape
done

step done
date -u > "$OUT/DONE"
sleep 900
destroy
