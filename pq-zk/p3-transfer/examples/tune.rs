//! Merkle cap, FRI arity and final polynomial at blowup 16, 42 queries (proven bound, about 100 bits).
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed};
use pq_p3_transfer::prover::{config_full, Tuning};
use pq_p3_transfer::{public_values, sample, TransferAir};

fn main() {
    println!("shape cap arity final   bytes");
    for (i, o) in [(1, 2), (16, 16)] {
        let t = sample::transfer(i, o, 7);
        let pv = public_values(&t.public()).unwrap();
        let air = TransferAir::new(t.shape().unwrap(), None);
        for cap in [0usize, 2, 3, 4, 5] {
            for arity in [1usize, 2, 3] {
                for fin in [0usize, 2, 3, 4] {
                    let tu = Tuning { log_blowup: 4, queries: 42, cap_height: cap, max_log_arity: arity, log_final_poly_len: fin, ..Tuning::default() };
                    let (pre, _) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
                    let proof = prove_with_preprocessed(&config_full(&tu, None), &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
                    let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
                    println!("{i:>2}x{o:<2} {cap:>3} {:>5} {fin:>5} {n:>7}", 1 << arity);
                }
            }
        }
    }
}
