//! Proving and checking a transfer with the dedicated STARK, zero-knowledge, 128 bits proven (bench/soundness.py),
//! with BLAKE2s for every commitment and the transcript.
//!
//! A proof on the wire: "PQP3", log2 of the rows (1 byte), the length of the statement (u32 LE), the statement
//! (`TransferPublic::to_bytes`), then the STARK (bincode). The statement travels with the proof, as SP1's public
//! values do, so a node reads what was proved from the proof it checked.

use core::sync::atomic::{AtomicU64, Ordering};

use blake2::{Blake2s256, Digest as _};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, Com, PreprocessedVerifierKey, Proof, StarkConfig,
};
use pq_relation::transfer::TransferPublic;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::{public_values, Transfer, TransferAir, F};

#[cfg(not(feature = "d8"))]
type Challenge = BinomialExtensionField<F, 4>;
/// Degree 8 (about 2^248): 128 bits proven with 58 queries (bench/soundness.py).
#[cfg(feature = "d8")]
type Challenge = BinomialExtensionField<F, 8>;

/// BLAKE2s-256 over bytes (unkeyed, no salt or personalization): hashes the Merkle leaves, compresses two digests
/// into one (64 bytes, a single compression) and runs the Fiat-Shamir transcript. 32-byte digests give 128 bits
/// against collisions.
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

type FieldHash = SerializingHasher<Blake2sHash>;
type Compress = CompressionFunctionFromHasher<Blake2sHash, 2, 32>;
type Dft = Radix2DitParallel<F>;
type Mmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, 4>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Blake2sHash, 32>>;
pub type Config = StarkConfig<HidingFriPcs<F, Dft, Mmcs, ExtensionMmcs<F, Challenge, Mmcs>, StdRng>, Challenge, Challenger>;

pub const MAGIC: &[u8; 4] = b"PQP3";
/// Settings: blowup 16, 58 queries, 16 bits of grinding, challenges from KoalaBear^8 (feature d8): 131 bits proven
/// (BCIKS20, Johnson regime; bench/soundness.py). Without d8 the challenge field (about 2^124) is too small for that.
#[cfg(not(any(feature = "blowup64", feature = "blowup256")))]
pub const LOG_BLOWUP: usize = 4;
#[cfg(feature = "blowup64")]
pub const LOG_BLOWUP: usize = 6;
#[cfg(all(feature = "blowup256", not(feature = "blowup64")))]
pub const LOG_BLOWUP: usize = 8;
#[cfg(not(feature = "d8"))]
pub const QUERIES: usize = 56;
#[cfg(all(feature = "d8", not(any(feature = "blowup64", feature = "blowup256"))))]
pub const QUERIES: usize = 58;
#[cfg(feature = "blowup64")]
pub const QUERIES: usize = 38;
#[cfg(all(feature = "blowup256", not(feature = "blowup64")))]
pub const QUERIES: usize = 29;
pub const POW_BITS: usize = 16;
/// Random codewords that hide the trace: at least the extension degree.
#[cfg(not(feature = "d8"))]
const RANDOM_CODEWORDS: usize = 4;
#[cfg(feature = "d8")]
const RANDOM_CODEWORDS: usize = 8;
pub const CAP_HEIGHT: usize = 0;
pub const MAX_LOG_ARITY: usize = 2;
pub const LOG_FINAL_POLY_LEN: usize = 4;
const MAX_PROOF: usize = 4 << 20;

/// The configuration, with `queries` FRI queries (the default for proofs: QUERIES). `seed`: None for fresh
/// randomness (what hides the private trace); Some for the commitment to the public schedule, which prover and
/// verifier must compute alike.
pub fn config_with(queries: usize, seed: Option<u64>) -> Config {
    config_full(&Tuning { queries, ..Tuning::default() }, seed)
}

/// The FRI settings, for the parameter sweeps.
pub struct Tuning {
    pub log_blowup: usize,
    pub queries: usize,
    pub pow_bits: usize,
    pub cap_height: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self { log_blowup: LOG_BLOWUP, queries: QUERIES, pow_bits: POW_BITS, cap_height: CAP_HEIGHT, max_log_arity: MAX_LOG_ARITY, log_final_poly_len: LOG_FINAL_POLY_LEN }
    }
}

pub fn config_full(t: &Tuning, seed: Option<u64>) -> Config {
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
    StarkConfig::new(HidingFriPcs::new(Dft::default(), mmcs, fri, RANDOM_CODEWORDS, rng()), Challenger::from_hasher(Vec::new(), Blake2sHash))
}

pub fn config() -> Config {
    config_with(QUERIES, None)
}

/// The schedule's commitment: the same for every prover and verifier.
fn schedule_config() -> Config {
    config_with(QUERIES, Some(0))
}

pub fn is_proof(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Proves a transfer; Err if its shape is out of range or a commitment is not canonical. An invalid transfer (that
/// does not balance, or is not in the tree) gives a proof that `verify` refuses.
pub fn prove(t: &Transfer) -> Result<Vec<u8>, String> {
    t.shape().ok_or("1 to 4 inputs and 1 to 16 outputs")?;
    let public = t.public();
    let pv = public_values(&public).ok_or("1 to 4 inputs and 1 to 16 outputs")?;
    let config = config();
    let air = TransferAir::new();
    let (pre, _) = setup_preprocessed(&schedule_config(), &air, air.log_rows).map_err(|e| format!("{e:?}"))?.ok_or("no schedule")?;
    let proof = prove_with_preprocessed(&config, &air, t.trace(air.rows()), &pv, Some(&pre)).map_err(|e| format!("{e:?}"))?;
    let stark = bincode::serde::encode_to_vec(&proof, bincode::config::standard()).map_err(|e| e.to_string())?;
    let statement = public.to_bytes();
    let mut out = Vec::with_capacity(9 + statement.len() + stark.len());
    out.extend_from_slice(MAGIC);
    out.push(air.log_rows as u8);
    out.extend_from_slice(&(statement.len() as u32).to_le_bytes());
    out.extend_from_slice(&statement);
    out.extend_from_slice(&stark);
    Ok(out)
}

/// The verifier's key of the schedule, computed by `cargo run --release --example schedule_keys` (with
/// `--features d8` for the degree-8 file) and checked by the tests: computing it
/// costs more than checking a proof. (inputs, outputs, width, degree bits, commitment)
#[cfg(not(feature = "d8"))]
pub const SCHEDULE_KEYS: &[u8] = include_bytes!("schedule_keys.bin");
#[cfg(feature = "d8")]
pub const SCHEDULE_KEYS: &[u8] = include_bytes!("schedule_keys_d8.bin");
/// The file SCHEDULE_KEYS comes from, in src/.
#[cfg(not(feature = "d8"))]
pub const SCHEDULE_KEYS_FILE: &str = "schedule_keys.bin";
#[cfg(feature = "d8")]
pub const SCHEDULE_KEYS_FILE: &str = "schedule_keys_d8.bin";
type KeyEntry = (u8, u8, u64, u64, Com<Config>);

/// The verifier's key of the schedule, computed.
pub fn compute_key() -> Result<PreprocessedVerifierKey<Config>, String> {
    let air = TransferAir::new();
    let (_, vk) = setup_preprocessed(&schedule_config(), &air, air.log_rows).map_err(|e| format!("{e:?}"))?.ok_or("no schedule")?;
    Ok(vk)
}

/// The key of the one canonical shape every transfer is proved in, as SCHEDULE_KEYS holds it.
pub fn all_keys_bytes() -> Result<Vec<u8>, String> {
    let c = crate::CANONICAL;
    let vk = compute_key()?;
    let keys: Vec<KeyEntry> = vec![(c.inputs as u8, c.outputs as u8, vk.width as u64, vk.degree_bits as u64, vk.commitment)];
    bincode::serde::encode_to_vec(&keys, bincode::config::standard()).map_err(|e| e.to_string())
}

fn stored_key() -> Result<PreprocessedVerifierKey<Config>, String> {
    // the stored key is for blowup 16; the blowup benchmarks compute theirs
    if cfg!(any(feature = "blowup64", feature = "blowup256")) {
        return compute_key();
    }
    let shape = crate::CANONICAL;
    let (keys, _): (Vec<KeyEntry>, usize) =
        bincode::serde::decode_from_slice(SCHEDULE_KEYS, bincode::config::standard()).map_err(|e| e.to_string())?;
    let (_, _, width, degree_bits, commitment) = keys
        .into_iter()
        .find(|k| (k.0 as usize, k.1 as usize) == (shape.inputs, shape.outputs))
        .ok_or("no key for this shape")?;
    Ok(PreprocessedVerifierKey { width: width as usize, degree_bits: degree_bits as usize, commitment })
}

/// Checks a proof; returns the statement it proves.
pub fn verify(bytes: &[u8]) -> Result<TransferPublic, String> {
    if !is_proof(bytes) || bytes.len() < 9 || bytes.len() > MAX_PROOF {
        return Err("not a dedicated transfer proof".into());
    }
    let log_rows = bytes[4] as usize;
    let n = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let statement = bytes.get(9..9 + n).ok_or("truncated statement")?;
    let public = TransferPublic::from_bytes(statement).ok_or("cannot read the statement")?;
    let pv = public_values(&public).ok_or("1 to 4 inputs and 1 to 16 outputs")?;
    let air = TransferAir::new();
    if air.log_rows != log_rows {
        return Err("wrong number of rows for this shape".into());
    }
    let (proof, used): (Proof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[9 + n..], bincode::config::standard()).map_err(|e| e.to_string())?;
    if 9 + n + used != bytes.len() {
        return Err("trailing bytes".into());
    }
    let config = config();
    let vk = stored_key()?;
    verify_with_preprocessed(&config, &air, &proof, &pv, Some(&vk)).map_err(|e| format!("{e:?}"))?;
    Ok(public)
}
