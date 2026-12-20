#!/bin/bash
# FCMP++ on Helios-383 and Selene-383: the upstream test on the original curves, then prove, verify and measure on
# the 383-bit cycle (1 input at 1 to 7 layers, 2 inputs at 6). Results as FCMP383 lines; see bench/results/fcmp383.txt.
set -eu
cd "$(dirname "$0")"
cargo test --release -p helioselene383
cargo test --release -p full-chain-membership-proofs tests::test_single_input
cargo test --release -p full-chain-membership-proofs tests383::measure_383 -- --nocapture 2>&1 | grep -E "FCMP383|test result"
