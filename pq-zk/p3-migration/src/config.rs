//! The proof settings, as the transfer proof uses them: BLAKE2s for every commitment and the transcript, blowup 16,
//! 58 queries, 16 bits of grinding, challenges from the degree-8 extension of KoalaBear, hiding. A larger blowup or
//! more grinding can be picked for measurements; the queries always follow, so the security stays the same.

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

/// log2 of the blowup: 4 (16); PQM_LOG_BLOWUP picks 4 to 8 for measurements.
pub fn log_blowup() -> usize {
    env_in("PQM_LOG_BLOWUP", 4..=8, 4)
}

/// Grinding bits: 16; PQM_POW picks 16 to 30 for measurements.
pub fn pow_bits() -> usize {
    env_in("PQM_POW", 16..=30, 16)
}

/// The queries that keep `SECURITY_BITS` with this blowup and grinding: 58 by default.
pub fn queries() -> usize {
    (2 * (SECURITY_BITS - pow_bits())).div_ceil(log_blowup())
}

/// `queries` FRI queries; fewer only in tests that check constraints, never for a real proof.
pub fn config_with(queries: usize) -> Config {
    config_seeded(queries, None)
}

/// With a seed, the commitment randomness is fixed: for the fixed (preprocessed) tables, whose commitment the
/// verifier recomputes. Without, fresh randomness hides the traces.
pub fn config_seeded(queries: usize, seed: Option<u64>) -> Config {
    let rng = || match seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => rand::make_rng::<StdRng>(),
    };
    let mmcs = Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0, rng());
    let fri = FriParameters {
        log_blowup: log_blowup(),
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
