//! The proof settings: BLAKE2s for every commitment and the transcript, 24 bits of grinding, challenges from the
//! degree-8 extension of KoalaBear, hiding. The prover picks the blowup, 8 to 64, and writes it in the proof: a
//! larger one gives a smaller proof and needs more memory. The queries follow from the blowup and the grinding, so
//! every choice keeps the same security.

use pq_blake2s_hash::challenger::Blake2sChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::SeedableRng;

pub type F = KoalaBear;
pub type Challenge = BinomialExtensionField<F, 8>;

/// BLAKE2s-256, eight messages at once with AVX2.
pub use pq_blake2s_hash::Blake2sHash;

pub type FieldHash = SerializingHasher<Blake2sHash>;
pub type Compress = CompressionFunctionFromHasher<Blake2sHash, 2, 32>;
type Dft = Radix2DitParallel<F>;
/// Salt elements a hiding leaf appends to its row.
pub const SALT_ELEMS: usize = 4;
pub type Mmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<F, Challenge, Mmcs>;
// field elements sampled as 24 bytes mod p, so a recursion circuit can follow the transcript
type Challenger = Blake2sChallenger<F>;
pub type Config = StarkConfig<HidingFriPcs<F, Dft, Mmcs, ExtensionMmcs<F, Challenge, Mmcs>, StdRng>, Challenge, Challenger>;

/// Bits of security the queries and grinding give together: 1.5 bits a query at blowup 8, 2 at 16 (log2(blowup) / 2
/// in the proven list-decoding regime), plus the grinding bits.
pub const SECURITY_BITS: usize = 131;

fn env_in(name: &str, range: core::ops::RangeInclusive<usize>, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).filter(|v| range.contains(v)).unwrap_or(default)
}

/// The blowups (log2) a proof may use: 8, 16, 32 and 64. A worst-case migration proof needs about 4, 7, 14 and 28 GB.
pub const LOG_BLOWUPS: core::ops::RangeInclusive<usize> = 3..=6;

/// log2 of the blowup the prover picks: 4 (16), so a machine with 8 GB can prove; PQM_LOG_BLOWUP picks 3, 5 or 6. A
/// polyseed migration in segments takes 3 (`segment::settings_for`).
pub fn log_blowup() -> usize {
    env_in("PQM_LOG_BLOWUP", LOG_BLOWUPS, 4)
}

/// Grinding bits: 24 (about a second on two threads; 28 took 17 s for 3% less proof); PQM_POW picks 16 to 30 for
/// measurements (the verifier must use the same).
pub fn pow_bits() -> usize {
    env_in("PQM_POW", 16..=30, 24)
}

/// The queries that keep `SECURITY_BITS` with this blowup and the grinding: 72, 54, 43 and 36.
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
    let mmcs = mmcs(rng());
    let fri = fri_parameters(queries, log_blowup, mmcs.clone());
    StarkConfig::new(HidingFriPcs::new(Dft::default(), mmcs, fri, 8, rng()), Challenger::new(Vec::new()))
}

/// The hiding BLAKE2s tree every commitment uses, salted from `rng`.
pub fn mmcs(rng: StdRng) -> Mmcs {
    Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0, rng)
}

/// The FRI settings, with `mmcs` for the folding rounds.
pub fn fri_parameters(queries: usize, log_blowup: usize, mmcs: Mmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow_bits(),
        mmcs: ExtensionMmcs::new(mmcs),
    }
}

pub fn config() -> Config {
    config_with(queries())
}

/// The non-hiding BLAKE2s tree of an outer (recursion) proof.
pub type OuterMmcs = p3_merkle_tree::MerkleTreeMmcs<F, u8, FieldHash, Compress, 2, 32>;
pub type OuterConfig =
    StarkConfig<p3_fri::TwoAdicFriPcs<F, Dft, OuterMmcs, ExtensionMmcs<F, Challenge, OuterMmcs>>, Challenge, Challenger>;

/// The settings of a proof that a recursion circuit ran: as `config`'s (BLAKE2s, degree 8, the same queries and
/// grinding for the same security), but not hiding. Everything such a circuit takes in is the inner proof, which is
/// itself hiding, so the outer proof shows nothing the inner proof does not.
///
/// PQM_OUTER_LOG_BLOWUP picks the blowup (log2, 1 to 6, default 3): a recursion circuit's tables are wide, so a
/// small blowup keeps the memory down; the queries grow to keep the security. For one migration proof (5.71 MB):
/// blowup 4, 7.01 MB in 28 s, 61 GB; blowup 8, 4.91 MB in 40 s, 104 GB; blowup 16, 3.84 MB in 66 s, 191 GB.
pub fn outer_config() -> OuterConfig {
    let log_blowup = env_in("PQM_OUTER_LOG_BLOWUP", 1..=6, 3);
    let mmcs = OuterMmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0);
    let fri = FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        num_queries: queries_for(log_blowup),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow_bits(),
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    StarkConfig::new(p3_fri::TwoAdicFriPcs::new(Dft::default(), mmcs, fri), Challenger::new(Vec::new()))
}
