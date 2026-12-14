//! Proof size and time against blowup, queries and grinding, at about 100 bits:
//! conjectured (log2 blowup bits a query) and proven, Johnson bound (half that).
use std::time::Instant;

use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::{prover::config_full, public_values, sample, TransferAir};

fn main() {
    let shapes = [(1, 2), (16, 16)];
    println!("bound      shape  blowup pow queries   bytes   prove_ms verify_ms");
    for (bound, div) in [("proven", 2usize)] {
        for log_blowup in [2usize, 3, 4, 5, 6] {
            for pow in [16usize] {
                let per = log_blowup as f64 / div as f64;
                let queries = ((100 - pow) as f64 / per).ceil() as usize;
                for (i, o) in shapes {
                    let t = sample::transfer(i, o, 7);
                    let pv = public_values(&t.public()).unwrap();
                    let min = (2 * queries + 16).next_power_of_two().trailing_zeros() as usize;
                    let air = TransferAir::new(t.shape().unwrap(), None);
                    let air = TransferAir::new(t.shape().unwrap(), Some(air.log_rows.max(min)));
                    let tu = pq_p3_transfer::prover::Tuning { log_blowup, queries, pow_bits: pow, ..Default::default() };
                    let sched = config_full(&tu, Some(0));
                    let (pre, vk) = setup_preprocessed(&sched, &air, air.log_rows).unwrap().unwrap();
                    let c = config_full(&tu, None);
                    let trace = t.trace(air.rows());
                    let t0 = Instant::now();
                    let proof = prove_with_preprocessed(&c, &air, trace, &pv, Some(&pre)).unwrap();
                    let pm = t0.elapsed().as_secs_f64() * 1e3;
                    let t0 = Instant::now();
                    verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
                    let vm = t0.elapsed().as_secs_f64() * 1e3;
                    let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
                    println!("{bound:<11} {i:>2}x{o:<2} {:>6} {pow:>3} {queries:>7} {n:>7} {pm:>10.1} {vm:>9.2}", 1 << log_blowup);
                }
            }
        }
    }
}
