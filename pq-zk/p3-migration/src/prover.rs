//! Proving and checking a migration with the multi-table STARK.
//!
//! A proof of 1 to 64 migrations. On the wire: "PQMA", which tables it has (4 bytes, little-endian, bit i for table
//! i of `airs()`), log2 of each present table's height (one byte a table), the public values (the relation's
//! `BatchPublic::to_bytes`: root, notes hash, count, then each migration's statement), then the batch STARK (bincode).
//!
//! A table nobody asks anything of is left out. The verifier sums every bus in one LogUp total, so a request to a
//! table that is not there leaves the total nonzero and the proof fails.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder};
use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use pq_relation::{BatchPublic, MigrationBatch, PublicValues};

use crate::blake::{self, Blake2s};
use crate::bytes::{ByteCounts, ByteTable, XorCounts, XorTable};
use crate::fieldmul::{self, FieldMul};
use crate::fixedmul::{self, FixedMul};
use crate::config::{config_seeded, log_blowup, queries_for, Config, F, LOG_BLOWUPS};
use crate::keccak::{self, Hasher, KeccakPerm};
use crate::leaf::{self, LeafHash};
use crate::merkle::{self, Merkle};
use crate::migration::{self, MigrationTable};
use crate::pbkdf2::{self, Pbkdf2};
use crate::sha256::{self, Sha256};
use crate::sha512::{self, Sha512};
use crate::secp::{self, SecpMul};
use crate::smul::{self, ScalarMul};

pub const MAGIC: &[u8; 4] = b"PQMA";
/// Rows every table has at least: hiding needs more than 2 (8 x 2 opening points + 58 queries) = 148.
pub const MIN_ROWS: usize = 256;
const SEED: u64 = 0x5051_4d33;
const TABLES: usize = 19;
/// Magic, table set and blowup.
pub const HEAD: usize = 9;
/// SHA-256 tables, and the most rows a table may have: KoalaBear's FFTs stop at 2^24 points, and a hiding trace
/// doubles before the blowup of 16. Polyseed needs about 20000 compressions, 8192 a table.
const SHA_TABLES: usize = 3;
const FIRST_SHA: usize = FIELDMUL + FIELDMUL_TABLES;
/// Field multiplication tables: a full batch's scalar multiplications take about a million products.
const FIELDMUL_TABLES: usize = 3;
const FIELDMUL: usize = FIXEDMUL + 1;
const FIXEDMUL: usize = 8;
/// 20 at blowup 8, 19 at 16, 18 at 32, 17 at 64.
fn max_log_rows(log_blowup: usize) -> usize {
    24 - 1 - log_blowup
}
/// Tables every proof has: bytes, xor, keccak-f, hasher, leaf, merkle, smul, blake2s, fixed-base smul, field
/// multiplication, migration.
const ALWAYS: u32 = 0x3ff | 1 << MIGRATION;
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
    Fixed(FixedMul<F>),
    FieldMul(FieldMul),
    Sha(Sha256),
    Sha512(Sha512),
    Secp(SecpMul<F>),
    Pbkdf2(Pbkdf2),
    Migration(MigrationTable),
}

/// What a proof is made and checked with.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// the blowup (log2) the prover picks; the verifier takes it from the proof
    pub log_blowup: usize,
    /// the queries that keep the security at the proof's blowup when `None`; fewer only in tests
    pub queries: Option<usize>,
    /// polyseed's PBKDF2 rounds: 10000; fewer only in tests
    pub polyseed_rounds: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { log_blowup: log_blowup(), queries: None, polyseed_rounds: pbkdf2::POLYSEED_ROUNDS }
    }
}

impl Settings {
    pub fn queries_at(&self, log_blowup: usize) -> usize {
        self.queries.unwrap_or_else(|| queries_for(log_blowup))
    }
}

/// The last rounds of a polyseed derivation whose first rounds were proved in segments: the round the migration
/// proof starts at, the state the segments left, and that state's commitment with its randomness.
#[derive(Clone, Copy, Debug)]
pub struct Tail {
    pub from: usize,
    pub start: pbkdf2::State,
    pub r: [u8; 32],
    pub c: [u32; 8],
}

/// The PBKDF2 table of a proof: the whole derivation, or its last rounds from `tail`.
fn pbkdf2_table(s: &Settings, tail: Option<(usize, [u32; 8])>) -> Pbkdf2 {
    match tail {
        Some((from, c)) => Pbkdf2 { rounds: s.polyseed_rounds, from, to: s.polyseed_rounds, c_in: c, c_out: [0; 8] },
        None => Pbkdf2::whole(s.polyseed_rounds),
    }
}

/// Every table a migration can use, in wire order.
fn all_airs(s: &Settings, public: &BatchPublic, pb: &Pbkdf2) -> Vec<MigrationAir> {
    let _ = s;
    vec![
        MigrationAir::Bytes(ByteTable),
        MigrationAir::Xor(XorTable),
        MigrationAir::Perm(KeccakPerm),
        MigrationAir::Hasher(Hasher),
        MigrationAir::Leaf(LeafHash),
        MigrationAir::Merkle(Merkle::default()),
        MigrationAir::Smul(ScalarMul::default()),
        // one amount commitment a migration
        // with the five hashes of the commitment a tail opens
        MigrationAir::Blake(Blake2s::new(public.items.len() + if pb.opens() { 5 } else { 0 }, MIN_ROWS)),
        MigrationAir::Fixed(FixedMul::default()),
        MigrationAir::FieldMul(FieldMul),
        MigrationAir::FieldMul(FieldMul),
        MigrationAir::FieldMul(FieldMul),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha(Sha256::default()),
        MigrationAir::Sha512(Sha512::default()),
        MigrationAir::Secp(SecpMul::default()),
        MigrationAir::Pbkdf2(*pb),
        MigrationAir::Migration(MigrationTable::new(public)),
    ]
}

/// The tables in a proof with these tables present.
pub fn airs(s: &Settings, present: u32, public: &BatchPublic, pb: &Pbkdf2) -> Vec<MigrationAir> {
    all_airs(s, public, pb).into_iter().enumerate().filter(|(i, _)| present >> i & 1 == 1).map(|(_, a)| a).collect()
}

fn indices(present: u32) -> Vec<usize> {
    (0..TABLES).filter(|i| present >> i & 1 == 1).collect()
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
            MigrationAir::Fixed($t) => $e,
            MigrationAir::FieldMul($t) => $e,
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

/// Which tables a batch uses, their traces, and the public values.
pub fn traces(batch: &MigrationBatch, s: &Settings, tail: Option<&Tail>) -> Result<(u32, Vec<RowMajorMatrix<F>>, BatchPublic, Pbkdf2), String> {
    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let (_, mig_t, public, req) = migration::trace::<F>(batch, s.polyseed_rounds, &mut counts)?;
    for &(a, b) in &req.xors {
        xors.add(a, b);
    }
    let (leaf_t, mut perms) = leaf::trace::<F>(&req.leaves, MIN_ROWS, &mut counts, &mut xors);
    let (merkle_t, mut blocks, _) = merkle::trace::<F>(&req.paths, MIN_ROWS);
    blocks.extend_from_slice(&req.blocks);
    let (hasher_t, inputs, _) = keccak::hasher_trace::<F>(&blocks, MIN_ROWS, &mut counts);
    perms.extend(inputs);
    let perm_t = keccak::perm_trace::<F>(&perms, MIN_ROWS);
    // G and H multiples go to the fixed-base table, the rest to the general one; nobody asks for inactive jobs
    let (fixed, mut jobs): (Vec<smul::Job>, Vec<smul::Job>) = req.smul.iter().filter(|j| j.active).cloned().partition(|j| fixedmul::base_index(j).is_some());
    while jobs.len() * smul::BLOCK < MIN_ROWS {
        let (gx, gy) = crate::ed::generator();
        jobs.push(smul::Job { scalar: [0; 32], x: gx, y: gy, active: false });
    }
    let mut muls = req.muls;
    let (smul_t, _) = smul::trace::<F>(&jobs, &mut counts, &mut muls);
    let (fixed_t, _) = fixedmul::trace::<F>(&fixed, MIN_ROWS, &mut muls);
    // an unused table's padding rows would still count bytes, so it is not made at all
    let pb = pbkdf2_table(s, tail.map(|t| (t.from, t.c)));
    if tail.is_some() && req.pbkdf2.is_none() {
        return Err("a PBKDF2 tail for a batch with no polyseed migration".into());
    }
    let (pbkdf2_t, more_sha, chain_blake) = match &req.pbkdf2 {
        Some(job) => {
            let ends = pbkdf2::Ends { start: tail.map(|t| (t.start, t.r)), r_out: None };
            let made = pbkdf2::trace::<F>(&pb, Some(job), &ends, MIN_ROWS, &mut counts, &mut xors)?;
            (Some(made.trace), made.sha, made.blake)
        }
        None => (None, vec![], vec![]),
    };
    let blake_jobs: Vec<blake::Job> = req.blake.iter().copied().chain(chain_blake).collect();
    let (blake_t, _) = blake::trace::<F>(&Blake2s::new(blake_jobs.len(), MIN_ROWS), &blake_jobs);
    let sha_jobs: Vec<sha256::Job> = req.sha.iter().copied().chain(more_sha).collect();
    // as few SHA-256 tables as hold the compressions, shared evenly
    let per_table = (1 << max_log_rows(s.log_blowup)) / sha256::ROUNDS;
    let used = sha_jobs.len().div_ceil(per_table).min(SHA_TABLES);
    let per = sha_jobs.len().div_ceil(used.max(1));
    let mut present = ALWAYS;
    let mut optional = vec![];
    for i in 0..used {
        optional.push((FIRST_SHA + i, sha256::trace::<F>(&sha_jobs[i * per..((i + 1) * per).min(sha_jobs.len())], MIN_ROWS, &mut counts).0));
    }
    if !req.sha512.is_empty() {
        optional.push((SECP - 1, sha512::trace::<F>(&req.sha512, MIN_ROWS, &mut counts).0));
    }
    if !req.secp.is_empty() {
        optional.push((SECP, secp::trace::<F>(&req.secp, &mut counts).0));
    }
    if let Some(t) = pbkdf2_t {
        optional.push((PBKDF2, t));
    }
    // as few field multiplication tables as hold the products, shared evenly; the first is always there
    let used = muls.len().div_ceil(1 << max_log_rows(s.log_blowup)).max(1);
    if used > FIELDMUL_TABLES {
        return Err("too many field products for the field multiplication tables".into());
    }
    let per = muls.len().div_ceil(used);
    let mut fieldmul_ts: Vec<_> = (0..used).map(|i| fieldmul::trace::<F>(&muls[(i * per).min(muls.len())..((i + 1) * per).min(muls.len())], MIN_ROWS, &mut counts)).collect();
    for (i, t) in fieldmul_ts.drain(1..).enumerate() {
        optional.insert(i, (FIELDMUL + 1 + i, t));
    }
    let mut all = vec![counts.trace::<F>(), xors.trace::<F>(), perm_t, hasher_t, leaf_t, merkle_t, smul_t, blake_t, fixed_t, fieldmul_ts.remove(0)];
    for (i, t) in optional {
        present |= 1 << i;
        all.push(t);
    }
    all.push(mig_t);
    Ok((present, all, public, pb))
}

/// Bus messages packed per lookup column: more lowers the proof size (each column is 8 base columns) and raises
/// the quotient's degree, up to the blowup. 3 at blowup 8, 7 at 16, 15 at 32 and 64 (measured best).
pub(crate) fn lookup_budget(log_blowup: usize) -> usize {
    match log_blowup {
        ..=3 => 3,
        4 => 7,
        _ => 15,
    }
}

fn prover_data(config: &Config, log_blowup: usize, present: u32, airs: &[MigrationAir], degrees: &[usize]) -> Result<ProverData<Config>, String> {
    let budget = lookup_budget(log_blowup);
    // the tables that range-check many bytes: leaf, both scalar multiplications, field multiplication, PBKDF2,
    // migration
    let budgets: Vec<usize> =
        indices(present).into_iter().map(|i| match i { 4 => budget.min(5), 6 | FIXEDMUL | SECP | PBKDF2 | MIGRATION => budget,
            i if (FIELDMUL..FIRST_SHA).contains(&i) => budget, _ => 0 }).collect();
    Ok(ProverData::from_airs_and_degrees_with_lookup_budgets(config, airs, degrees, &budgets, log_blowup).map_err(|e| format!("{e:?}"))?)
}

/// The migration table, always last, has the public values, a byte each; a PBKDF2 tail has the commitment it opens.
fn public_values(airs: &[MigrationAir], public: &[u8]) -> Vec<Vec<F>> {
    airs.iter()
        .map(|a| match a {
            MigrationAir::Migration(_) => public.iter().map(|&b| F::from_u8(b)).collect(),
            MigrationAir::Pbkdf2(p) => p.public().into_iter().map(F::from_u32).collect(),
            _ => vec![],
        })
        .collect()
}

/// One migration as a batch of one, bound to no notes.
fn single(input: &pq_relation::Input) -> MigrationBatch {
    MigrationBatch { inputs: vec![input.clone()], notes_hash: [0; 32] }
}

/// Proves the migration `input` with `queries` FRI queries: only tests use fewer than a real proof.
pub fn prove_with(input: &pq_relation::Input, queries: usize) -> Result<Vec<u8>, String> {
    prove_settings(input, &Settings { queries: Some(queries), ..Settings::default() })
}

pub fn prove_settings(input: &pq_relation::Input, s: &Settings) -> Result<Vec<u8>, String> {
    prove_migrations(&single(input), s)
}

pub fn prove(input: &pq_relation::Input) -> Result<Vec<u8>, String> {
    prove_settings(input, &Settings::default())
}

/// Proves every migration of `batch` in one proof.
pub fn prove_migrations(batch: &MigrationBatch, s: &Settings) -> Result<Vec<u8>, String> {
    prove_migrations_tail(batch, s, None)
}

/// As `prove_migrations`, with the polyseed migration's PBKDF2 started at `tail` (its segments prove the rest).
pub fn prove_migrations_tail(batch: &MigrationBatch, s: &Settings, tail: Option<&Tail>) -> Result<Vec<u8>, String> {
    let lb = s.log_blowup;
    if !LOG_BLOWUPS.contains(&lb) {
        return Err("blowup not allowed".into());
    }
    let queries = s.queries_at(lb);
    let (present, traces, public, pb) = traces(batch, s, tail)?;
    if traces.iter().any(|t| t.height() > 1 << max_log_rows(lb)) {
        return Err("a table is past the most rows KoalaBear's FFTs take with hiding at this blowup (2^19 at 16)".into());
    }
    let airs = airs(s, present, &public, &pb);
    let fixed = config_seeded(queries, lb, Some(SEED));
    let degrees: Vec<usize> = traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) + 1).collect();
    let data = prover_data(&fixed, lb, present, &airs, &degrees)?;
    let config = config_seeded(queries, lb, None);
    let public_bytes = public.to_bytes();
    let pv_all = public_values(&airs, &public_bytes);
    let instances: Vec<_> = airs.iter().zip(&traces).zip(&pv_all).map(|((air, trace), pv)| StarkInstance { air, trace, public_values: pv.clone() }).collect();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let mut out = MAGIC.to_vec();
    out.extend(present.to_le_bytes());
    out.push(lb as u8);
    out.extend(traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) as u8));
    // with a PBKDF2 table: the round it starts at and the commitment it opens (zero from round 1)
    if present >> PBKDF2 & 1 == 1 {
        out.extend((pb.from as u32).to_le_bytes());
        out.extend(pb.c_in.iter().flat_map(|w| w.to_le_bytes()));
    }
    out.extend(&public_bytes);
    out.extend(bincode::serde::encode_to_vec(&proof, bincode::config::standard()).map_err(|e| e.to_string())?);
    Ok(out)
}

pub fn verify_with(bytes: &[u8], queries: usize) -> Result<PublicValues, String> {
    verify_settings(bytes, &Settings { queries: Some(queries), ..Settings::default() })
}

/// Checks a proof of one migration.
pub fn verify_settings(bytes: &[u8], s: &Settings) -> Result<PublicValues, String> {
    let mut public = verify_migrations(bytes, s)?;
    if public.items.len() != 1 || public.notes_hash != [0; 32] {
        return Err("not a proof of one migration".into());
    }
    Ok(public.items.remove(0))
}

pub fn verify(bytes: &[u8]) -> Result<PublicValues, String> {
    verify_settings(bytes, &Settings::default())
}

/// Checks a proof of a batch, and returns what it makes public. A proof whose polyseed derivation starts after round
/// 1 is refused: it is checked with its segments, by `verify_with_segments`.
pub fn verify_migrations(bytes: &[u8], s: &Settings) -> Result<BatchPublic, String> {
    let (public, tail) = verify_migrations_tail(bytes, s)?;
    if tail.is_some() {
        return Err("a polyseed migration proved in segments: check it with its segments".into());
    }
    Ok(public)
}

/// A migration proof taken apart: everything a verifier, native or in a recursion circuit, needs.
pub struct OpenedProof {
    /// What the proof makes public.
    pub public: BatchPublic,
    /// The round and commitment a PBKDF2 tail starts from, if the derivation was proved in segments.
    pub tail: Option<(usize, [u32; 8])>,
    /// The tables, in proof order.
    pub airs: Vec<MigrationAir>,
    pub proof: BatchProof<Config>,
    /// Public values per table.
    pub public_values: Vec<Vec<F>>,
    /// The fixed tables' commitments and the lookup layout.
    pub data: ProverData<Config>,
    /// The verifier's settings: blowup, queries and grinding.
    pub config: Config,
}

/// Reads a migration proof and rebuilds its tables, fixed commitments and settings, without checking the proof.
pub fn open_proof(bytes: &[u8], s: &Settings) -> Result<OpenedProof, String> {
    if bytes.len() < HEAD || &bytes[..4] != MAGIC {
        return Err("not a migration proof".into());
    }
    let present = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let lb = bytes[8] as usize;
    if !LOG_BLOWUPS.contains(&lb) {
        return Err("blowup not allowed".into());
    }
    let queries = s.queries_at(lb);
    if present & ALWAYS != ALWAYS || present >> TABLES != 0 {
        return Err("bad table set".into());
    }
    let n = present.count_ones() as usize;
    let at = HEAD + n;
    if bytes.len() < at + pq_relation::BATCH_HEADER {
        return Err("not a migration proof".into());
    }
    let logs = &bytes[HEAD..at];
    let mut tail = None;
    let mut at = at;
    if present >> PBKDF2 & 1 == 1 {
        if bytes.len() < at + 36 {
            return Err("not a migration proof".into());
        }
        let from = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let c: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes(bytes[at + 4 + 4 * i..at + 8 + 4 * i].try_into().unwrap()));
        if from == 0 || from > s.polyseed_rounds {
            return Err("bad PBKDF2 start".into());
        }
        if from > 1 {
            tail = Some((from, c));
        } else if c != [0; 8] {
            return Err("a commitment for a derivation from round 1".into());
        }
        at += 36;
    }
    if logs.iter().any(|&l| !(8..=max_log_rows(lb) as u8).contains(&l)) {
        return Err("bad table height".into());
    }
    let count = u32::from_le_bytes(bytes[at + pq_relation::BATCH_HEADER - 4..at + pq_relation::BATCH_HEADER].try_into().unwrap()) as usize;
    if count == 0 || count > pq_relation::MAX_BATCH {
        return Err("bad batch size".into());
    }
    let head = at + pq_relation::BATCH_HEADER + pq_relation::BATCH_ITEM * count;
    if bytes.len() < head {
        return Err("not a migration proof".into());
    }
    let public_bytes = &bytes[at..head];
    let public = BatchPublic::from_bytes(public_bytes).ok_or("bad public values")?;
    for (i, p) in public.items.iter().enumerate() {
        if public.items[..i].iter().any(|q| q.statement_key_image == p.statement_key_image) {
            return Err("a key image twice in one batch".into());
        }
    }
    let (proof, _): (BatchProof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[head..], bincode::config::standard()).map_err(|e| e.to_string())?;
    let pb = pbkdf2_table(s, tail);
    let airs = airs(s, present, &public, &pb);
    let fixed = config_seeded(queries, lb, Some(SEED));
    let degrees: Vec<usize> = logs.iter().map(|&l| l as usize + 1).collect();
    let data = prover_data(&fixed, lb, present, &airs, &degrees)?;
    let config = config_seeded(queries, lb, None);
    let public_values = public_values(&airs, public_bytes);
    Ok(OpenedProof { public, tail, airs, proof, public_values, data, config })
}

/// Checks a proof of a batch: what it makes public, and the round and commitment its PBKDF2 tail starts from.
pub fn verify_migrations_tail(bytes: &[u8], s: &Settings) -> Result<(BatchPublic, Option<(usize, [u32; 8])>), String> {
    let o = open_proof(bytes, s)?;
    verify_batch(&o.config, &o.airs, &o.proof, &o.public_values, &o.data.common).map_err(|e| format!("{e:?}"))?;
    Ok((o.public, o.tail))
}

#[allow(dead_code)]
fn _assert_field(_: impl Field) {}
