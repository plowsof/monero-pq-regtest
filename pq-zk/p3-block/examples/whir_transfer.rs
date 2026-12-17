//! The 1-in, 2-out transfer proof with WHIR in place of FRI (the recursion library's WhirUniPcs), to compare sizes.
//! Not zero-knowledge: WhirUniPcs does not hide (ZK = false), so this is a lower bound on a hiding WHIR proof.
//! 128 bits under the Johnson bound, 16 bits of grinding, degree-8 challenges, width-24 Poseidon2, 12-element digests.
//! cargo run --release --features d8 --example whir_transfer -- <log inverse rate> <folding factor>
use std::time::Instant;

use p3_challenger::DuplexChallenger;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_koala_bear::{KoalaBear as F, Poseidon2KoalaBear};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::pcs::whir::uni::WhirUniPcs;
use p3_sumcheck::layout::PrefixProver;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, StarkConfig};
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption};
use pq_p3_transfer::{public_values, sample, TransferAir};
use rand::SeedableRng;

type EF = BinomialExtensionField<F, 8>;
type Perm = Poseidon2KoalaBear<24>;
type Hash = PaddingFreeSponge<Perm, 24, 12, 12>;
type Compress = TruncatedPermutation<Perm, 2, 12, 24>;
type P = <F as Field>::Packing;
type Mmcs = MerkleTreeMmcs<P, P, Hash, Compress, 2, 12>;
type Ch = DuplexChallenger<F, Perm, 24, 12>;
type Pcs = WhirUniPcs<EF, F, Radix2DFTSmallBatch<F>, Mmcs, Ch, PrefixProver<F, EF>>;

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).filter_map(|s| s.parse().ok()).collect();
    let (rate, fold) = (a.first().copied().unwrap_or(2), a.get(1).copied().unwrap_or(4));
    let perm = Perm::new_from_rng_128(&mut rand::rngs::StdRng::seed_from_u64(1));
    let mmcs = Mmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), 0);
    let params = ProtocolParameters {
        security_level: 128,
        pow_bits: 16,
        round_log_inv_rates: vec![],
        folding_factor: FoldingFactor::Constant(fold),
        soundness_type: SecurityAssumption::JohnsonBound,
        starting_log_inv_rate: rate,
    };
    let ch = Ch::new(perm);
    let config = StarkConfig::new(Pcs::new(params, Radix2DFTSmallBatch::default(), mmcs, ch.clone(), 24), ch);
    let t = sample::transfer(1, 2, 7);
    let pv = public_values(&t.public()).unwrap();
    let air = TransferAir::new(t.shape().unwrap(), None);
    let (pre, vk) = setup_preprocessed(&config, &air, air.log_rows).unwrap().unwrap();
    let t0 = Instant::now();
    let proof = prove_with_preprocessed(&config, &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
    let ps = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    verify_with_preprocessed(&config, &air, &proof, &pv, Some(&vk)).unwrap();
    let vm = t0.elapsed().as_secs_f64() * 1e3;
    let n = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).unwrap().len();
    let ood = bincode::serde::encode_to_vec(&proof.opened_values, bincode::config::standard()).unwrap().len();
    let pcs = bincode::serde::encode_to_vec(&proof.opening_proof, bincode::config::standard()).unwrap().len();
    println!("WHIR rate 1/{}, folding {fold}: proof {n} bytes (opened values {ood}, WHIR arguments {pcs}), made in {ps:.2} s, checked in {vm:.1} ms",
        1 << rate);
}
