//! pq-p3-transfer [runs]: prove and verify a 1 in -> 2 out PQ transfer with the dedicated Plonky3 STARK, plain and
//! zero-knowledge (hiding), and print the proof size and times. Also checks that wrong public values are refused.

use std::time::Instant;

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, Poseidon2KoalaBear};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, StarkConfig};
use pq_p3_transfer::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type Challenge = BinomialExtensionField<F, 4>;
type Perm = Poseidon2KoalaBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type Packing = <F as Field>::Packing;
type Dft = Radix2DitParallel<F>;
type Challenger = DuplexChallenger<F, Perm, 16, 8>;

type ValMmcs = MerkleTreeMmcs<Packing, Packing, Hash, Compress, 2, 8>;
type PlainConfig = StarkConfig<TwoAdicFriPcs<F, Dft, ValMmcs, ExtensionMmcs<F, Challenge, ValMmcs>>, Challenge, Challenger>;

type HidingMmcs = MerkleTreeHidingMmcs<Packing, Packing, Hash, Compress, StdRng, 2, 8, 4>;
type ZkConfig =
    StarkConfig<HidingFriPcs<F, Dft, HidingMmcs, ExtensionMmcs<F, Challenge, HidingMmcs>, StdRng>, Challenge, Challenger>;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// FRI settings, from the environment (defaults in brackets): QUERIES [100 plain, 42 zero-knowledge], POW [16],
/// CAP (Merkle cap height) [0], ARITY (log2 of the folding arity) [2], FINAL (log2 of the final polynomial) [3].
/// Conjectured security: log_blowup x queries + pow bits = 100 bits by default (blowup 2 plain, 4 zero-knowledge).
fn fri<M>(mmcs: M, log_blowup: usize) -> FriParameters<M> {
    let queries = env("QUERIES", if log_blowup == 1 { 100 } else { 42 });
    FriParameters {
        log_blowup,
        log_final_poly_len: env("FINAL", 3),
        max_log_arity: env("ARITY", 2),
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: env("POW", 16),
        mmcs,
    }
}

fn plain_config() -> PlainConfig {
    let perm = default_koalabear_poseidon2_16();
    let mmcs = ValMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), env("CAP", 0));
    let pcs = TwoAdicFriPcs::new(Dft::default(), mmcs.clone(), fri(ExtensionMmcs::new(mmcs), 1));
    StarkConfig::new(pcs, Challenger::new(perm))
}

fn zk_config() -> ZkConfig {
    let perm = default_koalabear_poseidon2_16();
    let mmcs = HidingMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), env("CAP", 0), rand::make_rng::<StdRng>());
    let pcs = HidingFriPcs::new(Dft::default(), mmcs.clone(), fri(ExtensionMmcs::new(mmcs), 2), 4, rand::make_rng::<StdRng>());
    StarkConfig::new(pcs, Challenger::new(perm))
}

fn digest(rng: &mut StdRng) -> Digest {
    core::array::from_fn(|_| F::from_u32(rng.random_range(0..0x7f00_0000)))
}

/// A transfer of 5 XMR (in piconero) to 3.99 + 1.0 with a fee of 0.01, from leaf 2,345,678 of a full-depth tree.
pub fn sample(rng: &mut StdRng) -> Transfer {
    let path: [Digest; DEPTH] = core::array::from_fn(|_| digest(rng));
    Transfer {
        spend_key: digest(rng),
        rho: digest(rng),
        amount: 5_000_000_000_000,
        randomness: digest(rng),
        leaf_index: 2_345_678,
        path,
        outputs: [
            Output { owner_commitment: digest(rng), amount: 3_990_000_000_000, randomness: digest(rng) },
            Output { owner_commitment: digest(rng), amount: 1_000_000_000_000, randomness: digest(rng) },
        ],
        fee: 10_000_000_000,
        notes_hash: digest(rng),
    }
}

macro_rules! run {
    ($name:expr, $config:expr, $log_rows:expr, $t:expr, $runs:expr) => {{
        let config = $config;
        let air = TransferAir::new($log_rows);
        let (pre_data, pre_vk) = setup_preprocessed(&config, &air, air.log_rows).unwrap().unwrap();
        let pv = $t.public_values();
        let (mut prove_ms, mut verify_ms) = (f64::MAX, f64::MAX);
        let mut proof = None;
        for _ in 0..$runs {
            let trace = $t.trace(air.rows());
            let t0 = Instant::now();
            let p = prove_with_preprocessed(&config, &air, trace, &pv, Some(&pre_data)).unwrap();
            prove_ms = prove_ms.min(t0.elapsed().as_secs_f64() * 1e3);
            let t0 = Instant::now();
            verify_with_preprocessed(&config, &air, &p, &pv, Some(&pre_vk)).expect("valid proof refused");
            verify_ms = verify_ms.min(t0.elapsed().as_secs_f64() * 1e3);
            proof = Some(p);
        }
        let proof = proof.unwrap();
        let bytes = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap();
        let z = zstd::encode_all(&bytes[..], 19).unwrap();

        // the same proof against other public values: refused
        for (what, at) in [("root", PV_ROOT), ("key image", PV_KEY_IMAGE), ("amount out", PV_AC1), ("fee", PV_FEE),
                           ("owner out", PV_OC1), ("notes", PV_NOTES)] {
            let mut bad = pv.clone();
            bad[at] += F::ONE;
            assert!(verify_with_preprocessed(&config, &air, &proof, &bad, Some(&pre_vk)).is_err(), "{what} changed: accepted");
        }
        println!("{:<16} {:>4} rows  proof {:>8} bytes, zstd {:>8}  prove {:>8.1} ms  verify {:>6.2} ms  (best of {})",
                 $name, air.rows(), bytes.len(), z.len(), prove_ms, verify_ms, $runs);
    }};
}

fn main() {
    let runs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let mut rng = StdRng::seed_from_u64(7);
    let t = sample(&mut rng);
    println!("PQ transfer, 1 in -> 2 out, Merkle depth {DEPTH}: {WIDTH} columns, Poseidon2 (KoalaBear)");
    if env("PLAIN", 1) == 1 {
        run!("plain", plain_config(), 6, t, runs);
    }
    run!("zero-knowledge", zk_config(), env("ZK_LOG_ROWS", 7), t, runs);
}
