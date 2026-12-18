//! What hashing costs inside the transaction proof: N BLAKE3 compressions proved with Plonky3's BLAKE3 AIR, against
//! the whole transfer proof with BLAKE2s-256 in place of Poseidon2 (src/blake2s.rs), N BLAKE2s compressions (pq-zk/blake2s-air), and the transfer proof (256 Poseidon2 hashes and the rest of the
//! relation), all with the transfer proof's settings
//! (degree-8 challenges, blowup 16, 58 queries, 16 bits of grinding). A BLAKE2s compression takes 64 bytes, so one
//! Merkle node of 32-byte digests is one compression.
//! cargo run --release --features d8 --example hash_cost -- 256
use std::time::Instant;

use pq_blake2s_air::{generate_trace_rows as blake2s_rows, Blake2sAir, NUM_BLAKE2S_COLS};
use p3_blake3_air::{generate_trace_rows, Blake3Air, NUM_BLAKE3_COLS};
use p3_uni_stark::{prove, prove_with_preprocessed, setup_preprocessed, verify, verify_with_preprocessed};
use pq_p3_transfer::blake2s as b2;
use pq_p3_transfer::{prover::config_full, prover::Tuning, public_values, sample, TransferAir, F};
use rand::{RngExt, SeedableRng};

fn size<T: serde::Serialize>(p: &T) -> usize {
    bincode::serde::encode_to_vec(p, bincode::config::standard()).unwrap().len()
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(256);
    let tu = Tuning::default();
    let c = config_full(&tu, None);

    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let air = TransferAir::new(t.shape().unwrap(), None);
    let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
    let mut best = (f64::MAX, f64::MAX, 0);
    for _ in 0..3 {
        let trace = t.trace(air.rows());
        let t0 = Instant::now();
        let proof = prove_with_preprocessed(&c, &air, trace, &pv, Some(&pre)).unwrap();
        let pm = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
        best = (best.0.min(pm), best.1.min(t0.elapsed().as_secs_f64() * 1e3), size(&proof));
    }
    {
        let t = b2::sample(1, 2, 7);
        let pv = t.public_values();
        let air = b2::Blake2sTransferAir::new();
        let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let mut best = (f64::MAX, f64::MAX, 0);
        for _ in 0..3 {
            let trace = t.trace(air.rows());
            let t0 = Instant::now();
            let proof = prove_with_preprocessed(&c, &air, trace, &pv, Some(&pre)).unwrap();
            let pm = t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
            best = (best.0.min(pm), best.1.min(t0.elapsed().as_secs_f64() * 1e3), size(&proof));
        }
        println!("BLAKE2s transfer proof (167 hashes + relation, {} columns), 2^{} rows: {} bytes, made in {:.2} s, checked in {:.1} ms",
            b2::WIDTH, air.log_rows, best.2, best.0, best.1);
    }
    {
        let t = b2::sample(1, 2, 7);
        let pv = t.public_values();
        let air = b2::Blake2sTransferAir::new();
        let cb = pq_p3_transfer::blake2s_config::config(&tu, None);
        let (pre, vk) = setup_preprocessed(&pq_p3_transfer::blake2s_config::config(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let mut best = (f64::MAX, f64::MAX, 0);
        for _ in 0..3 {
            let trace = t.trace(air.rows());
            let t0 = Instant::now();
            let proof = prove_with_preprocessed(&cb, &air, trace, &pv, Some(&pre)).unwrap();
            let pm = t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            verify_with_preprocessed(&cb, &air, &proof, &pv, Some(&vk)).unwrap();
            best = (best.0.min(pm), best.1.min(t0.elapsed().as_secs_f64() * 1e3), size(&proof));
        }
        println!("BLAKE2s transfer proof, no Poseidon (BLAKE2s commitments and transcript; 167 hashes + relation, {} columns), 2^{} rows: {} bytes, made in {:.2} s, checked in {:.1} ms",
            b2::WIDTH, air.log_rows, best.2, best.0, best.1);
    }
    println!("Poseidon2 transfer proof (256 hashes + relation), 2^{} rows: {} bytes, made in {:.2} s, checked in {:.1} ms",
        air.log_rows, best.2, best.0, best.1);

    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let bair = Blake3Air {};
    let mut best = (f64::MAX, f64::MAX, 0);
    for _ in 0..3 {
        let inputs: Vec<[u32; 24]> = (0..n).map(|_| core::array::from_fn(|_| rng.random())).collect();
        let trace = generate_trace_rows::<F>(inputs, tu.log_blowup);
        let t0 = Instant::now();
        let proof = prove(&c, &bair, trace, &[]).unwrap();
        let pm = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify(&c, &bair, &proof, &[]).unwrap();
        best = (best.0.min(pm), best.1.min(t0.elapsed().as_secs_f64() * 1e3), size(&proof));
    }
    println!("BLAKE3 AIR, {n} compressions, {NUM_BLAKE3_COLS} columns: {} bytes, made in {:.2} s, checked in {:.1} ms",
        best.2, best.0, best.1);

    let air2 = Blake2sAir {};
    let mut best = (f64::MAX, f64::MAX, 0);
    for _ in 0..3 {
        let inputs: Vec<([u32; 16], [u32; 8], [u32; 4])> = (0..n)
            .map(|_| (core::array::from_fn(|_| rng.random()), core::array::from_fn(|_| rng.random()), [64, 0, u32::MAX, 0]))
            .collect();
        let trace = blake2s_rows::<F>(inputs, tu.log_blowup);
        let t0 = Instant::now();
        let proof = prove(&c, &air2, trace, &[]).unwrap();
        let pm = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify(&c, &air2, &proof, &[]).unwrap();
        best = (best.0.min(pm), best.1.min(t0.elapsed().as_secs_f64() * 1e3), size(&proof));
    }
    println!("BLAKE2s AIR, {n} compressions, {NUM_BLAKE2S_COLS} columns: {} bytes, made in {:.2} s, checked in {:.1} ms",
        best.2, best.0, best.1);
}
