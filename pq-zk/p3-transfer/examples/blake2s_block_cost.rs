//! What a block proof costs per BLAKE2s transaction proof, with no Poseidon anywhere. First counts the BLAKE2s
//! compressions a verifier does to check one transaction proof; then proves tables of that many compressions, for
//! 1, 2, 4 ... transactions (TXS, default "1 2"), with BLAKE2s commitments. The block proof's other work (field
//! arithmetic of the constraint check and of FRI folding) is not in the tables.
//! Settings for the tables: LOG_BLOWUP, QUERIES, POW_BITS (default: the transaction proof's).
use std::sync::atomic::Ordering;
use std::time::Instant;

use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use pq_p3_transfer::blake2s_table::Blake2sTableAir;
use pq_p3_transfer::prover::{config_full as config, Tuning, COMPRESSIONS, COUNTING};
use pq_p3_transfer::{public_values, sample, TransferAir};

fn size<T: serde::Serialize>(p: &T) -> usize {
    bincode::serde::encode_to_vec(p, bincode::config::standard()).unwrap().len()
}

fn main() {
    let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let tx_tuning = Tuning::default();
    let d = Tuning::default();
    let tu = Tuning { log_blowup: env("LOG_BLOWUP", d.log_blowup), queries: env("QUERIES", d.queries), pow_bits: env("POW_BITS", d.pow_bits), ..d };
    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| std::thread::available_parallelism().map(|n| n.to_string()).unwrap_or_default());

    // one transaction proof, then count what checking it hashes
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let air = TransferAir::new();
    let (pre, vk) = setup_preprocessed(&config(&tx_tuning, Some(0)), &air, air.log_rows).unwrap().unwrap();
    let c = config(&tx_tuning, None);
    let t0 = Instant::now();
    let proof = prove_with_preprocessed(&c, &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
    let tx_prove = t0.elapsed().as_secs_f64();
    COUNTING.store(true, Ordering::Relaxed);
    COMPRESSIONS.store(0, Ordering::Relaxed);
    verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).unwrap();
    let per_tx = COMPRESSIONS.load(Ordering::Relaxed) as usize;
    // a smaller table, for a quick check of this example
    let per_tx_table = env("PER_TX", per_tx);
    println!("threads {threads}");
    println!("transaction proof: {} bytes, made in {:.2} s; checking it takes {per_tx} BLAKE2s compressions", size(&proof), tx_prove);

    let txs: Vec<usize> = std::env::var("TXS").unwrap_or("1 2".into()).split_whitespace().filter_map(|x| x.parse().ok()).collect();
    for k in txs {
        let table = Blake2sTableAir::new(k * per_tx_table);
        let (pre, vk) = setup_preprocessed(&config(&tu, Some(0)), &table, table.log_rows).unwrap().unwrap();
        let c = config(&tu, None);
        let trace = table.trace(k as u32);
        let t0 = Instant::now();
        let proof = prove_with_preprocessed(&c, &table, trace, &[], Some(&pre)).unwrap();
        let pt = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        verify_with_preprocessed(&c, &table, &proof, &[], Some(&vk)).unwrap();
        let vt = t0.elapsed().as_secs_f64() * 1e3;
        println!(
            "{k} tx: {} compressions, 2^{} rows x {} columns, blowup 2^{} q{} pow{}: proof {} bytes, made in {:.2} s ({:.2} s a transaction), checked in {:.1} ms",
            k * per_tx_table, table.log_rows, pq_blake2s_air::rows::NUM_ROW_COLS, tu.log_blowup, tu.queries, tu.pow_bits, size(&proof), pt, pt / k as f64, vt
        );
    }
}
