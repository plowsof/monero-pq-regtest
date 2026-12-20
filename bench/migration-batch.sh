#!/bin/bash
# Batched migration proofs: sizes, times, peak memory. Results in /root/out.
set -u
OUT=/root/out; mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
ENVF=/proc/1/environ
ID=$(tr '\0' '\n' <$ENVF | sed -n 's/^CONTAINER_ID=//p'); KEY=$(tr '\0' '\n' <$ENVF | sed -n 's/^CONTAINER_API_KEY=//p')
die() { curl -s -X DELETE -H "Authorization: Bearer $KEY" "https://console.vast.ai/api/v0/instances/$ID/" >/dev/null; }
(sleep 5400; die) &
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
step machine; lscpu | grep -E "Model name|^CPU\(s\)"; free -g | head -2
Q=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us 2>/dev/null || echo -1); P=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us 2>/dev/null || echo 100000)
T=$(nproc); if [ "$Q" -gt 0 ] 2>/dev/null; then T=$((Q / P)); fi
export RAYON_NUM_THREADS=$T; echo "threads $T"
export DEBIAN_FRONTEND=noninteractive
command -v /usr/bin/time >/dev/null || { apt-get update -qq && apt-get install -y -qq time >/dev/null; }
t() { /usr/bin/time -f "peak memory %M KB, wall %e s" /root/migtest --ignored --test-threads=1 --nocapture "$@" 2>&1 | grep -E -A1 "migrations,|test result|panicked|peak memory" | tee -a $OUT/results.txt; }
step "3 spend key, with the refusal checks"; echo "## 3 spend key" >> $OUT/results.txt; /usr/bin/time -f "peak memory %M KB, wall %e s" /root/migtest --test-threads=1 --nocapture a_batch_of 2>&1 | grep -E -A1 "migrations,|test result|panicked|peak memory" | tee -a $OUT/results.txt
step "single migrations, every path"; echo "## singles" >> $OUT/results.txt; /usr/bin/time -f "peak memory %M KB, wall %e s" /root/migtest --test-threads=1 --nocapture migration_proves migrations_prove 2>&1 | grep -E "bytes, proved|test result|panicked|peak memory" | tee -a $OUT/results.txt
step mixed; echo "## mixed 8" >> $OUT/results.txt; t a_mixed_batch
step "64 widths"; PQM_BATCH=64 /root/migtest --ignored --nocapture table_widths 2>&1 | grep -E "rows|cells" | tee -a $OUT/results.txt
for n in 16 64; do step "$n spend key"; echo "## $n spend key" >> $OUT/results.txt; PQM_BATCH=$n t a_full_batch; done
step "64 view key"; echo "## 64 view key" >> $OUT/results.txt; PQM_PATH=1 PQM_BATCH=64 t a_full_batch
step DONE
touch "$OUT/DONE"
(sleep 300; die) &
