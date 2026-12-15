//! The 1 in -> 2 out proof at about 128 bits, proven bound: blowup 16, 56 queries, 16 bits of grinding.
use std::time::Instant;

use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::prover::{config_full, Tuning};
use pq_p3_transfer::{public_values, sample, TransferAir};

fn main() {
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let base = TransferAir::new(t.shape().unwrap(), None);
    let air = TransferAir::new(t.shape().unwrap(), Some(base.log_rows.max(8)));
    let tu = Tuning::default();
    let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
    for _ in 0..3 {
        let t0 = Instant::now();
        let proof = prove_with_preprocessed(&config_full(&tu, None), &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
        let pm = t0.elapsed().as_secs_f64() * 1e3;
        let t0 = Instant::now();
        verify_with_preprocessed(&config_full(&tu, None), &air, &proof, &pv, Some(&vk)).unwrap();
        let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
        println!("{} queries: {n} bytes, prove {pm:.0} ms, check {:.2} ms", pq_p3_transfer::prover::QUERIES, t0.elapsed().as_secs_f64() * 1e3);
    }
}
