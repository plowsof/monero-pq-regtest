#!/bin/bash
# Benchmarks by role, all on one machine in one run: wallet user, node operator, prover. Results in /root/out.
# Run as root on a fresh Ubuntu 22.04 box: bash bench/roles.sh [git ref, default master]. Needs about 300 GB of RAM
# for the largest recursion runs (a Polyseed migration folded whole, a block of 42 transactions in one circuit).
set -u
REF=${1:-master}
OUT=/root/out; mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
T() { /usr/bin/time -f "  wall %e s, peak %M KB" "$@"; }
F='^warning|^ *[|]|^ *-->|^ *= |^\s*$|^[0-9]* [|]|table_rows|running for over|^ *Compiling|^ *Finished|^ *Running'

step machine
lscpu | grep -E "Model name|^CPU\(s\)|MHz"; free -g | head -2; echo "cgroup memory limit: $(cat /sys/fs/cgroup/memory.max 2>/dev/null)"

step packages
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates git curl jq time unzip clang \
  build-essential cmake pkg-config libboost-chrono-dev libboost-date-time-dev libboost-filesystem-dev \
  libboost-locale-dev libboost-program-options-dev libboost-regex-dev libboost-serialization-dev libboost-system-dev \
  libboost-thread-dev libssl-dev libzmq3-dev libunbound-dev libsodium-dev libunwind8-dev liblzma-dev \
  libreadline6-dev libexpat1-dev libpgm-dev libhidapi-dev libusb-1.0-0-dev libudev-dev libsecp256k1-dev >/dev/null
curl -sSLo /tmp/protoc.zip "https://github.com/protocolbuffers/protobuf/releases/download/v37.0/protoc-37.0-linux-x86_64.zip"
unzip -qo /tmp/protoc.zip -d /usr/local
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
# SP1 only for the one aggregate the end-to-end test still makes with it
curl -sL https://sp1up.succinct.xyz | bash >/dev/null
/root/.sp1/bin/sp1up -v 6.10.0 >/dev/null 2>&1
export PATH="/root/.sp1/bin:$PATH"
cd /root && git clone -q https://github.com/plowsof/monero-pq-regtest && cd monero-pq-regtest && git checkout -q "$REF"
git submodule update -q --init --force
echo "commit $(git log --oneline -1)"
R=/root/monero-pq-regtest

step "build: monerod, wallets, pq-bench"
t=$(date +%s)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DARCH=x86-64 -DBUILD_TESTS=OFF -DUSE_DEVICE_TREZOR=OFF >/dev/null
cmake --build build -j"$(nproc)" --target daemon simplewallet wallet_rpc_server pq_wallet_seed pq_bench 2>&1 | grep -E "error|Error" | head -20
echo "  monerod build $(( $(date +%s) - t )) s"
step "build: PQ tools and tests"
t=$(date +%s)
(cd pq-zk && cargo build -q --release -p pq-zk-tools && cargo build -q --release -p pq-relation --features json --bins) 2>&1 | grep -E "^error" -A6
(cd pq-zk/p3-transfer && cargo test -q --release --features d8 --no-run && cargo build -q --release --features d8 --examples) 2>&1 | grep -E "^error" -A6
(cd pq-zk/p3-migration && cargo test -q --release --no-run) 2>&1 | grep -E "^error" -A6
echo "  PQ build $(( $(date +%s) - t )) s"

step "wallet: legacy transaction (Monero today), one thread"
build/bin/pq-bench 50 2>&1 | tail -12
step "wallet: scanning PQ notes, one thread"
(cd pq-zk && RAYON_NUM_THREADS=1 ./target/release/pq-kem-bench 2000) 2>&1 | tail -12

step "wallet: transfer proof (1 in, 2 out) at the default settings, all threads and 2 threads"
cd $R/pq-zk/p3-transfer
for th in "$(nproc)" 2; do
  echo "-- RAYON_NUM_THREADS=$th"
  for i in 1 2 3; do RAYON_NUM_THREADS=$th POW=24 T cargo run -q --release --features d8 --example blowup -- 16 2>&1 | grep -vE "$F"; done
done
cd $R

step "wallet and node: the whole regtest test with real proofs (every seed scheme, transfers, rollback, restart)"
PQ_ZK_QUICK=0 T tests/pq_migration/zk-e2e.sh build/bin pq-zk/target/release "$OUT/zk-results.txt" > "$OUT/zk-e2e.log" 2>&1
echo "  zk-e2e exit $?"
grep -E "^(ok|FAIL|skip)|wall .* peak" "$OUT/zk-e2e.log" | tail -60
cat "$OUT/zk-results.txt"

step "prover: a migration proof folded (recursion, BLAKE2s outer proof)"
(cd pq-zk/p3-migration && PQM_PROVE_OUTER=1 PQM_OUTER=blake2s T cargo test -q --release a_migration_proof_verifies_in_a_recursion_circuit -- --ignored --nocapture 2>&1 | grep -vE "$F")
step "prover: a Polyseed migration folded whole (19 segments of 500 rounds, the wallet's default)"
(cd pq-zk/p3-migration && PQM_PIECE=500 PQM_PROVE_OUTER=1 PQM_OUTER=blake2s PQM_OUTER_LOG_BLOWUP=1 PQM_ALU_LANES=32 T cargo test -q --release a_polyseed_migration_folds_with_its_segments -- --ignored --nocapture 2>&1 | grep -vE "$F")
step "prover: a block of 42 transactions in one circuit"
(cd pq-zk/p3-transfer && PQT_TRANSFERS=42 PQT_PROVE_OUTER=1 PQT_OUTER_LOG_BLOWUP=1 PQT_ALU_LANES=28 T cargo test -q --release --features d8 --test recursion transfer_proofs_verify_in_a_recursion_circuit -- --ignored --nocapture 2>&1 | grep -vE "$F")
step "prover: a block of 42 transactions folded as a tree (fours, one fold at a time)"
(cd pq-zk/p3-transfer && PQT_TRANSFERS=42 PQT_ARITY=4 T cargo test -q --release --features d8 --test recursion transfer_proofs_fold_as_a_tree -- --ignored --nocapture 2>&1 | grep -vE "$F")
step "prover: a block of 42 transactions folded as a tree (pairs at blowup 16, one fold at a time)"
(cd pq-zk/p3-transfer && PQT_TRANSFERS=42 PQT_ARITY=2 PQT_OUTER_LOG_BLOWUP=4 PQT_FOLD_LOG_BLOWUP=4 T cargo test -q --release --features d8 --test recursion transfer_proofs_fold_as_a_tree -- --ignored --nocapture 2>&1 | grep -vE "$F")
step "prover and node: block proofs folded into a day proof (2 and 8 blocks of 1 transaction)"
(cd pq-zk/p3-transfer && PQT_BLOCKS=2 PQT_TRANSFERS=1 PQT_PROVE_OUTER=1 T cargo test -q --release --features d8 --test recursion block_proofs_fold_into_a_day_proof -- --ignored --nocapture 2>&1 | grep -vE "$F")
(cd pq-zk/p3-transfer && PQT_BLOCKS=8 PQT_TRANSFERS=1 PQT_DAY_LOG_BLOWUP=2 PQT_PROVE_OUTER=1 T cargo test -q --release --features d8 --test recursion block_proofs_fold_into_a_day_proof -- --ignored --nocapture 2>&1 | grep -vE "$F")

step DONE
touch "$OUT/DONE"
