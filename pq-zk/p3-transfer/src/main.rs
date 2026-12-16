//! pq-p3-transfer [runs]: prove and check PQ transfers of several shapes with the dedicated STARK (zero-knowledge,
//! 100 bits), and print the proof size and times.

use std::time::Instant;

use pq_p3_transfer::{prover, sample};

fn main() {
    let runs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    println!("PQ transfer, dedicated STARK (Plonky3, Poseidon2 over KoalaBear), zero-knowledge, 128 bits by the usual query count (blowup 16, 56 queries; 83 strictly proven, bench/soundness.py)");
    for (i, o) in [(1, 1), (1, 2), (2, 2), (4, 2), (4, 16)] {
        let t = sample::transfer(i, o, 7);
        let (mut prove_ms, mut verify_ms, mut size) = (f64::MAX, f64::MAX, 0);
        for _ in 0..runs {
            let t0 = Instant::now();
            let proof = prover::prove(&t).unwrap();
            prove_ms = prove_ms.min(t0.elapsed().as_secs_f64() * 1e3);
            let t0 = Instant::now();
            assert_eq!(prover::verify(&proof).expect("valid proof refused"), t.public());
            verify_ms = verify_ms.min(t0.elapsed().as_secs_f64() * 1e3);
            size = proof.len();
        }
        println!("{i:>2} in -> {o:>2} out  proof {size:>7} bytes  prove {prove_ms:>8.1} ms  check {verify_ms:>6.2} ms  (best of {runs})");
    }
}
