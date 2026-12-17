//! A 1-in, 2-out transfer proof at blowup 16, 128 proven bits: Merkle cap, FRI arity, final polynomial, grinding.
//! Each grinding bit above 16 saves half a query (2 bits a query at blowup 16).
use std::time::Instant;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::prover::{config_full, Tuning};
use pq_p3_transfer::{public_values, sample, TransferAir};

fn main() {
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let air = TransferAir::new(t.shape().unwrap(), None);
    println!("cap arity final pow queries   bytes  prove_s verify_ms");
    let mut runs = vec![];
    for cap in [0usize, 2, 4, 5, 6] { for arity in [1usize, 2, 3] { for fin in [2usize, 4, 5] { runs.push((cap, arity, fin, 16usize)); } } }
    for pow in [20usize, 24] { runs.push((5, 2, 4, pow)); }
    for (cap, arity, fin, pow) in runs {
        let queries = 58 - (pow - 16) / 2;
        let tu = Tuning { log_blowup: 4, queries, pow_bits: pow, cap_height: cap, max_log_arity: arity, log_final_poly_len: fin };
        let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let c = config_full(&tu, None);
        let t0 = Instant::now();
        let proof = prove_with_preprocessed(&c, &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
        let ps = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
        let vm = t0.elapsed().as_secs_f64() * 1e3;
        let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
        println!("{cap:>3} {:>5} {fin:>5} {pow:>3} {queries:>7} {n:>7} {ps:>8.2} {vm:>9.1}", 1 << arity);
    }
}
