//! A 1-in, 2-out transfer proof at one blowup, with the queries that keep 128 proven bits (bench/soundness.py):
//! blowup 16: 58, 64: 38, 256: 29. Run one setting a process, to measure its peak memory:
//! cargo run --release --features d8 --example blowup -- 64
use std::time::Instant;

use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::{prover::config_full, prover::Tuning, public_values, sample, TransferAir};

fn main() {
    let blowup: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(16);
    let (log_blowup, queries): (usize, usize) = match blowup {
        16 => (4, 58),
        64 => (6, 38),
        256 => (8, 29),
        _ => panic!("blowup 16, 64 or 256"),
    };
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let min = (2 * queries + 16).next_power_of_two().trailing_zeros() as usize;
    let air = TransferAir::new(t.shape().unwrap(), None);
    let air = TransferAir::new(t.shape().unwrap(), Some(air.log_rows.max(min)));
    let tu = Tuning { log_blowup, queries, ..Default::default() };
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
    println!("blowup {blowup:3}, {queries} queries, 2^{} rows: proof {} bytes, made in {:.2} s, checked in {:.1} ms (best of 3)",
        air.log_rows, best.2, best.0, best.1);
}
