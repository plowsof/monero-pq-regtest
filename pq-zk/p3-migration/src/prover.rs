//! Proving and checking a migration with the multi-table STARK.
//!
//! A proof on the wire: "PQM8", log2 of each table's height (one byte a table, in `airs()` order), the public values
//! (the relation's `PublicValues::to_bytes`, 129 bytes), then the batch STARK (bincode).

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder};
use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use pq_relation::PublicValues;

use crate::blake::{self, Blake2s};
use crate::bytes::{ByteCounts, ByteTable, XorCounts, XorTable};
use crate::config::{config_seeded, Config, F, QUERIES};
use crate::keccak::{self, Hasher, KeccakPerm};
use crate::leaf::{self, LeafHash};
use crate::merkle::{self, Merkle};
use crate::migration::{self, MigrationTable, PUBLIC_VALUES};
use crate::pbkdf2::{self, Pbkdf2};
use crate::sha256::{self, Sha256};
use crate::sha512::{self, Sha512};
use crate::secp::{self, SecpMul};
use crate::smul::{self, ScalarMul};

pub const MAGIC: &[u8; 4] = b"PQM8";
/// Rows every table has at least: hiding needs more than 2 (8 x 2 opening points + 58 queries) = 148.
pub const MIN_ROWS: usize = 256;
const SEED: u64 = 0x5051_4d33;
const TABLES: usize = 15;
/// SHA-256 tables, and the most rows a table may have: KoalaBear's FFTs stop at 2^24 points, and a hiding trace
/// doubles before the blowup of 16. Polyseed needs about 20000 compressions, 8192 a table.
const SHA_TABLES: usize = 3;
const MAX_LOG_ROWS: usize = 19;
const MIGRATION: usize = TABLES - 1;
const PBKDF2: usize = TABLES - 2;
const SECP: usize = TABLES - 3;

#[derive(Clone)]
pub enum MigrationAir {
    Bytes(ByteTable),
    Xor(XorTable),
    Perm(KeccakPerm),
    Hasher(Hasher),
    Leaf(LeafHash),
    Merkle(Merkle<F>),
    Smul(ScalarMul<F>),
    Blake(Blake2s),
    Sha(Sha256),
    Sha512(Sha512),
    Secp(SecpMul<F>),
    Pbkdf2(Pbkdf2),
    Migration(MigrationTable),
}

/// What a proof is made and checked with.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub queries: usize,
    /// polyseed's PBKDF2 rounds: 10000; fewer only in tests
    pub polyseed_rounds: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { queries: QUERIES, polyseed_rounds: pbkdf2::POLYSEED_ROUNDS }
    }
}

/// The tables for one migration.
pub fn airs(s: &Settings) -> Vec<MigrationAir> {
    vec![
        MigrationAir::Bytes(ByteTable),
        MigrationAir::Xor(XorTable),
        MigrationAir::Perm(KeccakPerm),
        MigrationAir::Hasher(Hasher),
        MigrationAir::Leaf(LeafHash),
        MigrationAir::Merkle(Merkle::default()),
        MigrationAir::Smul(ScalarMul::default()),
        MigrationAir::Blake(Blake2s::new(1, MIN_ROWS)),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha512(Sha512::default()),
        MigrationAir::Secp(SecpMul::default()),
        MigrationAir::Pbkdf2(Pbkdf2 { rounds: s.polyseed_rounds }),
        MigrationAir::Migration(MigrationTable::default()),
    ]
}

macro_rules! each {
    ($self:ident, $t:ident => $e:expr) => {
        match $self {
            MigrationAir::Bytes($t) => $e,
            MigrationAir::Xor($t) => $e,
            MigrationAir::Perm($t) => $e,
            MigrationAir::Hasher($t) => $e,
            MigrationAir::Leaf($t) => $e,
            MigrationAir::Merkle($t) => $e,
            MigrationAir::Smul($t) => $e,
            MigrationAir::Blake($t) => $e,
            MigrationAir::Sha($t) => $e,
            MigrationAir::Sha512($t) => $e,
            MigrationAir::Secp($t) => $e,
            MigrationAir::Pbkdf2($t) => $e,
            MigrationAir::Migration($t) => $e,
        }
    };
}

impl BaseAir<F> for MigrationAir {
    fn width(&self) -> usize {
        each!(self, t => BaseAir::<F>::width(t))
    }
    fn num_public_values(&self) -> usize {
        each!(self, t => BaseAir::<F>::num_public_values(t))
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        each!(self, t => BaseAir::<F>::preprocessed_trace(t))
    }
    fn preprocessed_width(&self) -> usize {
        each!(self, t => BaseAir::<F>::preprocessed_width(t))
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        each!(self, t => BaseAir::<F>::main_next_row_columns(t))
    }
    fn num_periodic_columns(&self) -> usize {
        each!(self, t => BaseAir::<F>::num_periodic_columns(t))
    }
    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        each!(self, t => BaseAir::<F>::periodic_columns(t))
    }
}

impl<AB: AirBuilder<F = F> + PermutationAirBuilder + InteractionBuilder> Air<AB> for MigrationAir {
    fn eval(&self, builder: &mut AB) {
        each!(self, t => t.eval(builder))
    }
}

/// The traces of every table for one migration, and the public values.
pub fn traces(input: &pq_relation::Input, s: &Settings) -> Result<(Vec<RowMajorMatrix<F>>, Vec<F>), String> {
    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let (_, mig_t, pvs, req) = migration::trace::<F>(input, s.polyseed_rounds, &mut counts)?;
    for &(a, b) in &req.xors {
        xors.add(a, b);
    }
    let (leaf_t, mut perms) = leaf::trace::<F>(&[req.leaf], MIN_ROWS, &mut counts, &mut xors);
    let (merkle_t, mut blocks, _) = merkle::trace::<F>(&[req.path], MIN_ROWS);
    blocks.extend_from_slice(&req.blocks);
    let (hasher_t, inputs, _) = keccak::hasher_trace::<F>(&blocks, MIN_ROWS, &mut counts);
    perms.extend(inputs);
    let perm_t = keccak::perm_trace::<F>(&perms, MIN_ROWS);
    let mut jobs = req.smul.clone();
    while jobs.len() * smul::BLOCK < MIN_ROWS {
        let (gx, gy) = crate::ed::generator();
        jobs.push(smul::Job { scalar: [0; 32], x: gx, y: gy, active: false });
    }
    let (smul_t, _) = smul::trace::<F>(&jobs, &mut counts);
    let (blake_t, _) = blake::trace::<F>(&Blake2s::new(req.blake.len(), MIN_ROWS), &req.blake);
    let (pbkdf2_t, more_sha, _) = pbkdf2::trace::<F>(&Pbkdf2 { rounds: s.polyseed_rounds }, req.pbkdf2.as_ref(), MIN_ROWS, &mut counts, &mut xors);
    let sha_jobs: Vec<sha256::Job> = req.sha.iter().copied().chain(more_sha).collect();
    let per = sha_jobs.len().div_ceil(SHA_TABLES).max(1);
    let sha_t: Vec<_> = (0..SHA_TABLES)
        .map(|i| sha256::trace::<F>(sha_jobs.get(i * per..((i + 1) * per).min(sha_jobs.len())).unwrap_or(&[]), MIN_ROWS, &mut counts).0)
        .collect();
    let (sha512_t, _) = sha512::trace::<F>(&req.sha512, MIN_ROWS, &mut counts);
    let (secp_t, _) = secp::trace::<F>(&req.secp, &mut counts);
    let mut all = vec![counts.trace::<F>(), xors.trace::<F>(), perm_t, hasher_t, leaf_t, merkle_t, smul_t, blake_t];
    all.extend(sha_t);
    all.extend([sha512_t, secp_t, pbkdf2_t, mig_t]);
    Ok((all, pvs))
}

/// Bus messages packed per lookup column: more lowers the proof size (each column is 8 base columns) and raises
/// the quotient's degree, up to the blowup.
fn lookup_budget() -> usize {
    std::env::var("PQM_LOOKUP_BUDGET").ok().and_then(|v| v.parse().ok()).unwrap_or(7)
}

fn prover_data(config: &Config, airs: &[MigrationAir], degrees: &[usize]) -> Result<ProverData<Config>, String> {
    // the tables that range-check many bytes: leaf, both scalar multiplications, PBKDF2, migration
    let budgets: Vec<usize> = (0..airs.len()).map(|i| match i { 4 => 5, 6 | SECP | PBKDF2 | MIGRATION => lookup_budget(), _ => 0 }).collect();
    Ok(ProverData::from_airs_and_degrees_with_lookup_budgets(config, airs, degrees, &budgets, crate::config::LOG_BLOWUP).map_err(|e| format!("{e:?}"))?)
}

fn public_values(pvs: &[F]) -> Vec<Vec<F>> {
    let mut v = vec![vec![]; TABLES];
    v[MIGRATION] = pvs.to_vec();
    v
}

/// Proves the migration `input` with `queries` FRI queries (QUERIES for a real proof).
pub fn prove_with(input: &pq_relation::Input, queries: usize) -> Result<Vec<u8>, String> {
    prove_settings(input, &Settings { queries, ..Settings::default() })
}

pub fn prove_settings(input: &pq_relation::Input, s: &Settings) -> Result<Vec<u8>, String> {
    let queries = s.queries;
    let (traces, pvs) = traces(input, s)?;
    if traces.iter().any(|t| t.height() > 1 << MAX_LOG_ROWS) {
        return Err("a table is past 2^19 rows, the most KoalaBear's FFTs take with hiding at blowup 16".into());
    }
    let airs = airs(s);
    let fixed = config_seeded(queries, Some(SEED));
    let degrees: Vec<usize> = traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) + 1).collect();
    let data = prover_data(&fixed, &airs, &degrees)?;
    let config = config_seeded(queries, None);
    let pv_all = public_values(&pvs);
    let instances: Vec<_> = airs.iter().zip(&traces).zip(&pv_all).map(|((air, trace), pv)| StarkInstance { air, trace, public_values: pv.clone() }).collect();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let mut out = MAGIC.to_vec();
    out.extend(traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) as u8));
    out.extend(pvs.iter().map(|v| v.as_canonical_u64() as u8));
    out.extend(bincode::serde::encode_to_vec(&proof, bincode::config::standard()).map_err(|e| e.to_string())?);
    Ok(out)
}

pub fn prove(input: &pq_relation::Input) -> Result<Vec<u8>, String> {
    prove_with(input, QUERIES)
}

pub fn verify_with(bytes: &[u8], queries: usize) -> Result<PublicValues, String> {
    verify_settings(bytes, &Settings { queries, ..Settings::default() })
}

pub fn verify_settings(bytes: &[u8], s: &Settings) -> Result<PublicValues, String> {
    let queries = s.queries;
    let head = MAGIC.len() + TABLES + PUBLIC_VALUES;
    if bytes.len() < head || &bytes[..4] != MAGIC {
        return Err("not a migration proof".into());
    }
    let logs = &bytes[4..4 + TABLES];
    if logs.iter().any(|&l| !(8..=MAX_LOG_ROWS as u8).contains(&l)) {
        return Err("bad table height".into());
    }
    let pv_bytes = &bytes[4 + TABLES..head];
    let public = PublicValues::from_bytes(pv_bytes).ok_or("bad public values")?;
    let (proof, _): (BatchProof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[head..], bincode::config::standard()).map_err(|e| e.to_string())?;
    let airs = airs(s);
    let fixed = config_seeded(queries, Some(SEED));
    let degrees: Vec<usize> = logs.iter().map(|&l| l as usize + 1).collect();
    let data = prover_data(&fixed, &airs, &degrees)?;
    let config = config_seeded(queries, None);
    let pvs: Vec<F> = pv_bytes.iter().map(|&b| F::from_u8(b)).collect();
    verify_batch(&config, &airs, &proof, &public_values(&pvs), &data.common).map_err(|e| format!("{e:?}"))?;
    Ok(public)
}

pub fn verify(bytes: &[u8]) -> Result<PublicValues, String> {
    verify_with(bytes, QUERIES)
}

#[allow(dead_code)]
fn _assert_field(_: impl Field) {}
