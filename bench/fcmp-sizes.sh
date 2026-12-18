#!/bin/bash
# FCMP++ (seraphis-migration/monero, the FCMP++ & Carrot beta stressnet release) measured on its own:
# serialized transaction sizes and weights for chosen shapes (its unit test that builds a full Carrot/FCMP++
# transaction, with the shape pinned instead of random), the membership proof size for every tree depth
# (membership_proof_size, from the release's Rust library), and verify times (its performance tests).
# Results in /root/out; /root/out/DONE when finished.
set -u
TAG=${TAG:-v0.19.0.0-beta.3.1}
OUT=/root/out
mkdir -p "$OUT"
exec > >(tee -a "$OUT/log.txt") 2>&1
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
step machine
lscpu | grep -E "Model name|^CPU\(s\)"
CPUS=$(nproc); [ "$CPUS" -gt 64 ] && CPUS=64
step tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential cmake pkg-config git curl ca-certificates time python3 \
  libssl-dev libzmq3-dev libunbound-dev libsodium-dev libunwind8-dev liblzma-dev libreadline6-dev libexpat1-dev \
  libpgm-dev libhidapi-dev libusb-1.0-0-dev libprotobuf-dev protobuf-compiler libudev-dev libboost-all-dev >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
. /root/.cargo/env
step source $TAG
git clone -q --recursive --branch "$TAG" --depth 1 https://github.com/seraphis-migration/monero /root/fcmp && cd /root/fcmp && git log --oneline -1
step pin the test shape
python3 - <<'PY'
p='tests/unit_tests/carrot_fcmp.cpp'
s=open(p).read()
s=s.replace('''    const size_t n_inputs = crypto::rand_range<size_t>(CARROT_MIN_TX_INPUTS, FCMP_PLUS_PLUS_MAX_INPUTS);
    const size_t n_outputs = crypto::rand_range<size_t>(CARROT_MIN_TX_OUTPUTS, FCMP_PLUS_PLUS_MAX_OUTPUTS);''','''    const char *env_in = getenv("FCMP_IN"), *env_out = getenv("FCMP_OUT"), *env_depth = getenv("FCMP_DEPTH");
    const size_t n_inputs = env_in ? (size_t)atoi(env_in) : crypto::rand_range<size_t>(CARROT_MIN_TX_INPUTS, FCMP_PLUS_PLUS_MAX_INPUTS);
    const size_t n_outputs = env_out ? (size_t)atoi(env_out) : crypto::rand_range<size_t>(CARROT_MIN_TX_OUTPUTS, FCMP_PLUS_PLUS_MAX_OUTPUTS);''',1)
s=s.replace('''    const std::size_t tree_depth = 3;''','''    const std::size_t tree_depth = env_depth ? (size_t)atoi(env_depth) : 3;''',1)
s=s.replace('''    const fcmp_pp::FcmpMembershipProof membership_proof = fcmp_pp::prove_membership(fcmp_proof_inputs_rust,
        n_tree_layers);''','''    const auto prove_t0 = std::chrono::steady_clock::now();
    const fcmp_pp::FcmpMembershipProof membership_proof = fcmp_pp::prove_membership(fcmp_proof_inputs_rust,
        n_tree_layers);
    const double prove_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - prove_t0).count();''',1)
s=s.replace('''    const cryptonote::blobdata tx_blob = cryptonote::tx_to_blob(tx);
''','''    const cryptonote::blobdata tx_blob = cryptonote::tx_to_blob(tx);
    std::cout << "FCMPSIZE inputs " << n_inputs << " outputs " << n_outputs << " tree_layers " << n_tree_layers
        << " blob " << tx_blob.size() << " weight " << cryptonote::get_transaction_weight(tx, tx_blob.size())
        << " fcmp_pp_bytes " << tx.rct_signatures.p.fcmp_pp.size()
        << " membership_proof " << membership_proof.size()
        << " prove_membership_ms " << prove_ms << std::endl;
    for (size_t layers = 1; layers <= 14; ++layers)
        std::cout << "FCMPLAYERS inputs " << n_inputs << " layers " << layers << " membership_proof_size "
            << ::membership_proof_size(n_inputs, layers) << std::endl;
''',1)
if '#include <chrono>' not in s:
    s='#include <chrono>\n#include <iostream>\n#include <cstdlib>\n'+s
open(p,'w').write(s)
print("patched", s.count('FCMPSIZE'))
PY
grep -n "SELENE_CHUNK_WIDTH\|HELIOS_CHUNK_WIDTH" src/fcmp_pp/curve_trees.h | head -4
step build
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON .. >/dev/null || echo "cmake FAILED"
make -j$CPUS unit_tests performance_tests 2>&1 | grep -E "error|Error" | head -20
ls -la tests/unit_tests/unit_tests tests/performance_tests/performance_tests 2>&1
step sizes
for shape in "1 2" "2 2" "1 3" "2 3" "3 2" "4 2" "8 2" "16 2"; do
  set -- $shape
  for depth in 3 4; do
    FCMP_IN=$1 FCMP_OUT=$2 FCMP_DEPTH=$depth timeout 1200 ./tests/unit_tests/unit_tests \
      --gtest_filter='carrot_fcmp.receive_scan_spend_and_verify_serialized_carrot_tx' 2>&1 | grep -E "FCMPSIZE|FCMPLAYERS|FAILED|PASSED" | tee -a "$OUT/sizes.txt"
  done
done
step verify times
timeout 1800 ./tests/performance_tests/performance_tests --filter='.*fcmp.*' --stats --loop-multiplier=1 2>&1 | tee "$OUT/perf-fcmp.txt" | tail -40
step DONE
touch "$OUT/DONE"
(sleep 300; ID=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_ID=//p'); KEY=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^CONTAINER_API_KEY=//p'); curl -s -X DELETE -H "Authorization: Bearer $KEY" "https://console.vast.ai/api/v0/instances/$ID/") &
