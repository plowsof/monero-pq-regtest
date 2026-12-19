//! The proof settings, as the transfer proof uses them: BLAKE2s for every commitment and the transcript, blowup 16,
//! 58 queries, 16 bits of grinding, challenges from the degree-8 extension of KoalaBear, hiding.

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

pub const LOG_BLOWUP: usize = 4;
pub const QUERIES: usize = 58;
pub const POW_BITS: usize = 16;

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
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 4,
        max_log_arity: 2,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: POW_BITS,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    StarkConfig::new(HidingFriPcs::new(Dft::default(), mmcs, fri, 8, rng()), Challenger::from_hasher(Vec::new(), Blake2sHash))
}

pub fn config() -> Config {
    config_with(QUERIES)
}
