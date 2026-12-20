//! A 1-in, 2-out transfer proof at one blowup and grinding (POW, default 16), with the queries that keep 131 bits:
//! ceil(2 (131 - POW) / log2(blowup)). Run one setting a process, to measure its peak memory:
//! POW=28 cargo run --release --features d8 --example blowup -- 64
use std::time::Instant;

use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::{prover::config_full, prover::Tuning, public_values, sample, TransferAir};

fn main() {
    let blowup: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(16);
    let log_blowup = match blowup {
        16 => 4,
        32 => 5,
        64 => 6,
        128 => 7,
        256 => 8,
        _ => panic!("blowup 16, 32, 64, 128 or 256"),
    };
    let pow_bits: usize = std::env::var("POW").ok().and_then(|v| v.parse().ok()).unwrap_or(16);
    let queries = (2 * (131 - pow_bits)).div_ceil(log_blowup);
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let air = TransferAir::new();
    let tu = Tuning { log_blowup, queries, pow_bits, ..Default::default() };
    let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
    let c = config_full(&tu, None);
    let mut best = (f64::MAX, f64::MAX, 0);
    for _ in 0..3 {
        let trace = t.trace(air.rows());
        let t0 = Instant::now();
        let proof = prove_with_preprocessed(&c, &air, trace, &pv, Some(&pre)).unwrap();
        let pm = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
        let vm = t0.elapsed().as_secs_f64() * 1e3;
        let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
        best = (best.0.min(pm), best.1.min(vm), n);
    }
    println!("blowup {blowup:3}, grinding {pow_bits}, {queries} queries, 2^{} rows: proof {} bytes, made in {:.2} s, checked in {:.1} ms (best of 3)",
        air.log_rows, best.2, best.0, best.1);
}
