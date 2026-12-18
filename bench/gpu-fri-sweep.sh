#!/bin/bash
# Fold FRI settings on the GPU (LDEs kept on the card), one fold at a time; all at 128 proven bits (bench/soundness.py).
# Upload src.tar.gz (pq-zk without target dirs), recursion.tar.gz (the patched Plonky3-recursion) and this
# script to /root, then: nohup bash /root/gpu-profile.sh &
# Results in /root/out; /root/out/DONE when finished. The box destroys itself 5 minutes after DONE, and
# at the latest when the onstart command's cap runs out.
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
lscpu | grep -E "Model name|^CPU\(s\)"
# The container may get a share of the CPUs: use that many threads, not all it can see.
CPUS=$(awk '$1 != "max" {print int($1 / $2 + 0.5)}' /sys/fs/cgroup/cpu.max 2>/dev/null)
[ -n "$CPUS" ] || CPUS=$(awk 'NR == 1 {q = $1} NR == 2 && q > 0 {print int(q / $1 + 0.5)}' \
	/sys/fs/cgroup/cpu/cpu.cfs_quota_us /sys/fs/cgroup/cpu/cpu.cfs_period_us 2>/dev/null)
[ -n "$CPUS" ] && [ "$CPUS" -gt 0 ] || CPUS=$(nproc)
echo "threads: $CPUS"
free -g | head -2

step tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential pkg-config git curl ca-certificates time >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
cd /root && tar xzf src.tar.gz && tar xzf recursion.tar.gz -C /
export PATH=/usr/local/cuda/bin:$PATH CUDA_ARCH=${CUDA_ARCH:-89} CARGO_BUILD_JOBS=$CPUS RAYON_NUM_THREADS=$CPUS
nvcc --version | tail -1


step build
B=/root/pq-zk/p3-block
(cd $B && CARGO_TARGET_DIR=t-gpu cargo build -q --release --features d8,cuda --example wall) || echo "GPU build FAILED"
# CPU numbers: the previous run (same box type)

run() {
	step "$1, $2 transfers, $3"
	env $3 /usr/bin/time -f "wall %e s, peak %M KB" timeout 1500 $B/t-$1/release/examples/wall $2 2>&1 | tee "$OUT/wall-$1-$2-$(echo $3 | tr -d "= ").txt"
}
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=3 FOLD_QUERIES=76 FOLD_POW=16 FOLD_CAP=0"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=3 FOLD_QUERIES=73 FOLD_POW=20 FOLD_CAP=0"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=4 FOLD_QUERIES=55 FOLD_POW=20 FOLD_CAP=0"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=5 FOLD_QUERIES=44 FOLD_POW=20 FOLD_CAP=0"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=5 FOLD_QUERIES=44 FOLD_POW=20 FOLD_CAP=4"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=4 FOLD_QUERIES=55 FOLD_POW=20 FOLD_CAP=4"
run gpu 42 "RESIDENT=1 FOLD_SERIAL=1 AGAIN=1 TABLE_ROWS=1 SKIP_CHILD_CHECKS=1 FOLD_LOG_BLOWUP=5 FOLD_QUERIES=46 FOLD_POW=16 FOLD_CAP=0"

step DONE
touch "$OUT/DONE"
sleep 600
destroy
