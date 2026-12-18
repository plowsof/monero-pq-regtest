//! A STARK configuration with no Poseidon anywhere: BLAKE2s-256 hashes the Merkle leaves, compresses two digests into
//! one (64 bytes, a single BLAKE2s compression) and runs the Fiat-Shamir transcript. 32-byte digests give 128 bits
//! against collisions. Everything else (hiding FRI, the extension field, blowup, queries, grinding) is the
//! Poseidon2 configuration's, so the two can be compared.
use core::sync::atomic::{AtomicU64, Ordering};

use blake2::{Blake2s256, Digest as _};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::prover::Tuning;
use crate::F;

/// BLAKE2s-256 over bytes (unkeyed, no salt or personalization).
#[derive(Copy, Clone, Debug, Default)]
pub struct Blake2sHash;

/// BLAKE2s compressions done so far (64 bytes each, at least one a hash): what a verifier inside a block proof
/// would have to prove.
pub static COMPRESSIONS: AtomicU64 = AtomicU64::new(0);

fn count(bytes: usize) {
    COMPRESSIONS.fetch_add(bytes.div_ceil(64).max(1) as u64, Ordering::Relaxed);
}

impl CryptographicHasher<u8, [u8; 32]> for Blake2sHash {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let bytes: Vec<u8> = input.into_iter().collect();
        count(bytes.len());
        Blake2s256::digest(&bytes).into()
    }
    fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 32] {
        let mut h = Blake2s256::new();
        let mut n = 0;
        for s in input {
            n += s.len();
            h.update(s);
        }
        count(n);
        h.finalize().into()
    }
}

#[cfg(not(feature = "d8"))]
type Challenge = BinomialExtensionField<F, 4>;
#[cfg(feature = "d8")]
type Challenge = BinomialExtensionField<F, 8>;
type FieldHash = SerializingHasher<Blake2sHash>;
type Compress = CompressionFunctionFromHasher<Blake2sHash, 2, 32>;
type Mmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, 4>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Blake2sHash, 32>>;
pub type Blake2sConfig = StarkConfig<HidingFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, Challenge, Mmcs>, StdRng>, Challenge, Challenger>;

#[cfg(not(feature = "d8"))]
const RANDOM_CODEWORDS: usize = 4;
#[cfg(feature = "d8")]
const RANDOM_CODEWORDS: usize = 8;

pub fn config(t: &Tuning, seed: Option<u64>) -> Blake2sConfig {
    let rng = || match seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => rand::make_rng::<StdRng>(),
    };
    let mmcs = Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), t.cap_height, rng());
    let fri = FriParameters {
        log_blowup: t.log_blowup,
        log_final_poly_len: t.log_final_poly_len,
        max_log_arity: t.max_log_arity,
        num_queries: t.queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: t.pow_bits,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    StarkConfig::new(
        HidingFriPcs::new(Radix2DitParallel::default(), mmcs, fri, RANDOM_CODEWORDS, rng()),
        Challenger::from_hasher(Vec::new(), Blake2sHash),
    )
}
