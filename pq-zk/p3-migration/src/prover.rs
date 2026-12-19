//! Proving and checking a migration with the multi-table STARK.
//!
//! A proof on the wire: "PQM3", log2 of each table's height (9 bytes, in `airs()` order), the public values (the
//! relation's `PublicValues::to_bytes`, 129 bytes), then the batch STARK (bincode).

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
use crate::smul::{self, ScalarMul};

pub const MAGIC: &[u8; 4] = b"PQM3";
/// Rows every table has at least: hiding needs more than 2 (8 x 2 opening points + 58 queries) = 148.
pub const MIN_ROWS: usize = 256;
const SEED: u64 = 0x5051_4d33;
const TABLES: usize = 9;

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
    Migration(MigrationTable),
}

/// The tables for one migration.
pub fn airs() -> Vec<MigrationAir> {
    vec![
        MigrationAir::Bytes(ByteTable),
        MigrationAir::Xor(XorTable),
        MigrationAir::Perm(KeccakPerm),
        MigrationAir::Hasher(Hasher),
        MigrationAir::Leaf(LeafHash),
        MigrationAir::Merkle(Merkle::default()),
        MigrationAir::Smul(ScalarMul::default()),
        MigrationAir::Blake(Blake2s::new(1, MIN_ROWS)),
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
pub fn traces(input: &pq_relation::Input) -> Result<(Vec<RowMajorMatrix<F>>, Vec<F>), String> {
    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let (_, mig_t, pvs, req) = migration::trace::<F>(input, &mut counts)?;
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
    Ok((vec![counts.trace::<F>(), xors.trace::<F>(), perm_t, hasher_t, leaf_t, merkle_t, smul_t, blake_t, mig_t], pvs))
}

/// Bus messages packed per lookup column: more lowers the proof size (each column is 8 base columns) and raises
/// the quotient's degree, up to the blowup.
fn lookup_budget() -> usize {
    std::env::var("PQM_LOOKUP_BUDGET").ok().and_then(|v| v.parse().ok()).unwrap_or(7)
}

fn prover_data(config: &Config, airs: &[MigrationAir], degrees: &[usize]) -> Result<ProverData<Config>, String> {
    // the tables that range-check many bytes: leaf (4), scalar multiplication (6), migration (8)
    let budgets: Vec<usize> = (0..airs.len()).map(|i| match i { 4 => 5, 6 | 8 => lookup_budget(), _ => 0 }).collect();
    Ok(ProverData::from_airs_and_degrees_with_lookup_budgets(config, airs, degrees, &budgets, crate::config::LOG_BLOWUP).map_err(|e| format!("{e:?}"))?)
}

fn public_values(pvs: &[F]) -> Vec<Vec<F>> {
    let mut v = vec![vec![]; TABLES];
    v[TABLES - 1] = pvs.to_vec();
    v
}

/// Proves the migration `input` with `queries` FRI queries (QUERIES for a real proof).
pub fn prove_with(input: &pq_relation::Input, queries: usize) -> Result<Vec<u8>, String> {
    let (traces, pvs) = traces(input)?;
    let airs = airs();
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
    let head = MAGIC.len() + TABLES + PUBLIC_VALUES;
    if bytes.len() < head || &bytes[..4] != MAGIC {
        return Err("not a migration proof".into());
    }
    let logs = &bytes[4..4 + TABLES];
    if logs.iter().any(|&l| !(8..=24).contains(&l)) {
        return Err("bad table height".into());
    }
    let pv_bytes = &bytes[4 + TABLES..head];
    let public = PublicValues::from_bytes(pv_bytes).ok_or("bad public values")?;
    let (proof, _): (BatchProof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[head..], bincode::config::standard()).map_err(|e| e.to_string())?;
    let airs = airs();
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
