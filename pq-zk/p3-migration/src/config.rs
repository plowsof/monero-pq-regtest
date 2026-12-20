//! The proof settings: BLAKE2s for every commitment and the transcript, 28 bits of grinding, challenges from the
//! degree-8 extension of KoalaBear, hiding. The prover picks the blowup, 16, 32 or 64, and writes it in the proof: a
//! larger one gives a smaller proof and needs more memory. The queries follow from the blowup and the grinding, so
//! every choice keeps the same security.

use blake2::{Blake2s256, Digest as _};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::SeedableRng;

pub type F = KoalaBear;
pub type Challenge = BinomialExtensionField<F, 8>;

#[derive(Copy, Clone, Debug, Default)]
pub struct Blake2sHash;

impl CryptographicHasher<u8, [u8; 32]> for Blake2sHash {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let bytes: Vec<u8> = input.into_iter().collect();
        Blake2s256::digest(&bytes).into()
    }
    fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 32] {
        let mut h = Blake2s256::new();
        for s in input {
            h.update(s);
        }
        h.finalize().into()
    }
}

type FieldHash = SerializingHasher<Blake2sHash>;
type Compress = CompressionFunctionFromHasher<Blake2sHash, 2, 32>;
type Dft = Radix2DitParallel<F>;
type Mmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, 4>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Blake2sHash, 32>>;
pub type Config = StarkConfig<HidingFriPcs<F, Dft, Mmcs, ExtensionMmcs<F, Challenge, Mmcs>, StdRng>, Challenge, Challenger>;

/// Bits of security the queries and grinding give together: 2 bits a query at blowup 16 (log2(blowup) / 2 in the
/// proven list-decoding regime), plus the grinding bits.
pub const SECURITY_BITS: usize = 131;

fn env_in(name: &str, range: core::ops::RangeInclusive<usize>, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).filter(|v| range.contains(v)).unwrap_or(default)
}

/// The blowups (log2) a proof may use: 16, 32 and 64. A worst-case migration proof needs about 7, 14 and 28 GB.
pub const LOG_BLOWUPS: core::ops::RangeInclusive<usize> = 4..=6;

/// log2 of the blowup the prover picks: 4 (16), so a machine with 8 GB can prove; PQM_LOG_BLOWUP picks 5 or 6.
pub fn log_blowup() -> usize {
    env_in("PQM_LOG_BLOWUP", LOG_BLOWUPS, 4)
}

/// Grinding bits: 28; PQM_POW picks 16 to 30 for measurements (the verifier must use the same).
pub fn pow_bits() -> usize {
    env_in("PQM_POW", 16..=30, 28)
}

/// The queries that keep `SECURITY_BITS` with this blowup and the grinding: 52, 42 and 35.
pub fn queries_for(log_blowup: usize) -> usize {
    (2 * (SECURITY_BITS - pow_bits())).div_ceil(log_blowup)
}

/// The queries at the prover's blowup.
pub fn queries() -> usize {
    queries_for(log_blowup())
}

/// `queries` FRI queries; fewer only in tests that check constraints, never for a real proof.
pub fn config_with(queries: usize) -> Config {
    config_seeded(queries, log_blowup(), None)
}

/// With a seed, the commitment randomness is fixed: for the fixed (preprocessed) tables, whose commitment the
/// verifier recomputes. Without, fresh randomness hides the traces.
pub fn config_seeded(queries: usize, log_blowup: usize, seed: Option<u64>) -> Config {
    let rng = || match seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => rand::make_rng::<StdRng>(),
    };
    let mmcs = Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0, rng());
    let fri = FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow_bits(),
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    StarkConfig::new(HidingFriPcs::new(Dft::default(), mmcs, fri, 8, rng()), Challenger::from_hasher(Vec::new(), Blake2sHash))
}

pub fn config() -> Config {
    config_with(queries())
}
