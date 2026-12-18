#!/bin/bash
# LDEs and Merkle trees on the GPU (pq-zk/p3-gpu), on a rented box: the kernels' equality tests on the GPU,
# then the block proof of 2 and of 42 transfers on the CPU only and with the GPU.
# Upload src.tar.gz (pq-zk without target dirs), recursion.tar.gz (the patched Plonky3-recursion) and this
# script to /root, then: nohup bash /root/gpu-stage1.sh &
# Results in /root/out; /root/out/DONE when finished. The box destroys itself 10 minutes after DONE, and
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

step "kernels against Plonky3, on the GPU"
(cd /root/pq-zk/p3-gpu && cargo test -q --release --features cuda 2>&1 | grep -E "^test |test result|panicked|differs")

step build
B=/root/pq-zk/p3-block
(cd $B && CARGO_TARGET_DIR=t-cpu cargo build -q --release --features d8) || echo "CPU build FAILED"
(cd $B && CARGO_TARGET_DIR=t-gpu cargo build -q --release --features d8,cuda) || echo "GPU build FAILED"

run() {
	step "$1, $2 transfers"
	FOLD_SERIAL=1 /usr/bin/time -f "wall %e s, peak %M KB" timeout 2400 $B/t-$1/release/pq-p3-block $2 2>&1 |
		grep -E "pq-p3-gpu|block proof|folded|re-proved|chained|fold|wall|panicked|error"
}
run cpu 2; run gpu 2; run cpu 2; run gpu 2
run gpu 42; run cpu 42

step DONE
touch "$OUT/DONE"
sleep 600
destroy
