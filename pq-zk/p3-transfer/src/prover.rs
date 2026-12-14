//! Proving and checking a transfer with the dedicated STARK, zero-knowledge, about 100 bits (conjectured).
//!
//! A proof on the wire: "PQP3", log2 of the rows (1 byte), the length of the statement (u32 LE), the statement
//! (`TransferPublic::to_bytes`), then the STARK (bincode). The statement travels with the proof, as SP1's public
//! values do, so a node reads what was proved from the proof it checked.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, Poseidon2KoalaBear};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, Proof, StarkConfig};
use pq_relation::transfer::TransferPublic;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::{public_values, Shape, Transfer, TransferAir, F};

type Challenge = BinomialExtensionField<F, 4>;
type Perm = Poseidon2KoalaBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type Packing = <F as Field>::Packing;
type Dft = Radix2DitParallel<F>;
type Challenger = DuplexChallenger<F, Perm, 16, 8>;
type HidingMmcs = MerkleTreeHidingMmcs<Packing, Packing, Hash, Compress, StdRng, 2, 8, 4>;
pub type Config =
    StarkConfig<HidingFriPcs<F, Dft, HidingMmcs, ExtensionMmcs<F, Challenge, HidingMmcs>, StdRng>, Challenge, Challenger>;

pub const MAGIC: &[u8; 4] = b"PQP3";
/// Settings: blowup 4 (log 2), 42 queries, 16 bits of grinding: 2 x 42 + 16 = 100 bits (conjectured).
pub const LOG_BLOWUP: usize = 2;
pub const QUERIES: usize = 42;
pub const POW_BITS: usize = 16;
const MAX_PROOF: usize = 4 << 20;

/// The configuration, with `queries` FRI queries (the default for proofs: QUERIES). `seed`: None for fresh
/// randomness (what hides the private trace); Some for the commitment to the public schedule, which prover and
/// verifier must compute alike.
pub fn config_with(queries: usize, seed: Option<u64>) -> Config {
    let perm = default_koalabear_poseidon2_16();
    let rng = || match seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => rand::make_rng::<StdRng>(),
    };
    let mmcs = HidingMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), 0, rng());
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 3,
        max_log_arity: 2,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: POW_BITS,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    StarkConfig::new(HidingFriPcs::new(Dft::default(), mmcs, fri, 4, rng()), Challenger::new(perm))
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
    let shape = t.shape().ok_or("1 to 16 inputs and outputs")?;
    let public = t.public();
    let pv = public_values(&public).ok_or("a root, key image or commitment that is not a canonical digest")?;
    let config = config();
    let air = TransferAir::new(shape, None);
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

/// Checks a proof; returns the statement it proves.
pub fn verify(bytes: &[u8]) -> Result<TransferPublic, String> {
    if !is_proof(bytes) || bytes.len() < 9 || bytes.len() > MAX_PROOF {
        return Err("not a dedicated transfer proof".into());
    }
    let log_rows = bytes[4] as usize;
    let n = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let statement = bytes.get(9..9 + n).ok_or("truncated statement")?;
    let public = TransferPublic::from_bytes(statement).ok_or("cannot read the statement")?;
    let shape = Shape::new(public.key_images.len(), public.outputs.len()).ok_or("1 to 16 inputs and outputs")?;
    let pv = public_values(&public).ok_or("a root, key image or commitment that is not a canonical digest")?;
    let air = TransferAir::new(shape, Some(log_rows));
    if air.log_rows != log_rows || log_rows > 12 {
        return Err("wrong number of rows for this shape".into());
    }
    let (proof, used): (Proof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[9 + n..], bincode::config::standard()).map_err(|e| e.to_string())?;
    if 9 + n + used != bytes.len() {
        return Err("trailing bytes".into());
    }
    let config = config();
    let (_, vk) = setup_preprocessed(&schedule_config(), &air, log_rows).map_err(|e| format!("{e:?}"))?.ok_or("no schedule")?;
    verify_with_preprocessed(&config, &air, &proof, &pv, Some(&vk)).map_err(|e| format!("{e:?}"))?;
    Ok(public)
}
