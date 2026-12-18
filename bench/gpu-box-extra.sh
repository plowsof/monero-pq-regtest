#!/bin/bash
# (ICICLE's CUDA backend needs a licence server that refused connections; the GPU figures come from these OpenVM runs)
# runs after gpu-box.sh: clean block re-runs, then OpenVM's prover on CPU and on GPU for the same synthetic circuit
exec > /root/out/extra.txt 2>&1
. /root/.cargo/env
export PATH=/usr/local/cuda/bin:$PATH CUDA_ARCH=89 CUDA_ARCHS=89 RAYON_NUM_THREADS=18
B=/root/pq-zk/p3-block
echo "=== $(date -u +%H:%M:%S) block proof of 2 transfers again, nothing else running"
for v in plain native plain native; do echo "-- $v"; /usr/bin/time -f "wall %e s, peak %M KB" $B/t-$v/release/pq-p3-block 2 | grep -E "block proof|folded|re-proved"; done
echo "=== $(date -u +%H:%M:%S) build OpenVM uniform_runner (CPU, native) and (CUDA)"
cd /root/stark-backend
RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR=t-cpu cargo build -q --release -p openvm-benchmark-synthetic --bin uniform_runner 2>&1 | grep -E "^error" | head -3
CARGO_TARGET_DIR=t-gpu cargo build -q --release -p openvm-benchmark-synthetic --features cuda --bin uniform_runner 2>&1 | grep -E "^error" | head -3
ls -la t-cpu/release/uniform_runner t-gpu/release/uniform_runner
# shapes like our block's biggest tables (2^17 x 152, 2^16 x 240), then bigger
for args in "--num-airs 1 --cols-per-air 152 --log-rows-per-air 17" "--num-airs 2 --cols-per-air 200 --log-rows-per-air 17" "--num-airs 4 --cols-per-air 100 --log-rows-per-air 20"; do
  for v in cpu gpu; do
    echo "=== $(date -u +%H:%M:%S) $v $args"
    /usr/bin/time -f "wall %e s, peak %M KB" timeout 900 t-$v/release/uniform_runner $args --constraints-per-col 2 2>&1 | grep -v "^\s*$" | tail -12
  done
done
echo "=== $(date -u +%H:%M:%S) extra done"
touch /root/out/EXTRA_DONE
