#!/bin/bash
# Wall-time profile of the block proof (examples/wall.rs), on the CPU only and with the GPU, on a rented box.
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


step "kernels against Plonky3, on the GPU"
(cd /root/pq-zk/p3-gpu && cargo test -q --release --features cuda 2>&1 | grep -E "^test |test result|panicked|differs|error" -A3)

step build
B=/root/pq-zk/p3-block
(cd $B && CARGO_TARGET_DIR=t-cpu cargo build -q --release --features d8 --example wall --bin pq-p3-block) || echo "CPU build FAILED"
(cd $B && CARGO_TARGET_DIR=t-gpu cargo build -q --release --features d8,cuda --example wall --bin pq-p3-block) || echo "GPU build FAILED"

step "every quotient through the kernels and checked against the CPU's, 2 and 42 transfers"
for n in 2 42; do
	QUOTIENT_CHECK=1 P3GPU_STATS=1 timeout 1200 $B/t-gpu/release/examples/wall $n >"$OUT/check-$n.txt" 2>&1
	echo "exit $?"
	grep -E "panicked|differs|quotients:|block proof" "$OUT/check-$n.txt"
	grep "^quotient:" "$OUT/check-$n.txt" | sort | uniq -c | sort -rn | head -20
done

step "the block proof checks, 8 transfers, with the GPU"
$B/t-gpu/release/pq-p3-block 8 2>&1 | grep -E "block proof|check|fell back|panicked|error"

run() {
	step "$1, $2 transfers, $3"
	env $3 /usr/bin/time -f "wall %e s, peak %M KB" timeout 1200 $B/t-$1/release/examples/wall $2 2>&1 | tee "$OUT/wall-$1-$2-${3//=/}.txt"
}
run cpu 42 P3GPU_SLOTS=0
run gpu 42 P3GPU_SLOTS=4
run gpu 42 P3GPU_SLOTS=8

step DONE
touch "$OUT/DONE"
sleep 600
destroy
