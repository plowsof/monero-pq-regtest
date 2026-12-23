//! A segment of a polyseed PBKDF2 derivation as a proof of its own: rounds `from` to `to`, starting from the state
//! a commitment hides (or from the salt at round 1) and ending in a commitment to the state it leaves. Only the
//! byte, XOR, SHA-256, PBKDF2 and BLAKE2s tables are in it, so a segment of 1000 rounds fits in a small machine.
//! The migration proof proves the last rounds and opens the last segment's commitment (`prover::Tail`).

use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::blake::{self, Blake2s};
use crate::bytes::{ByteCounts, ByteTable, XorCounts, XorTable};
use crate::config::{config_seeded, queries_for, Config, F, LOG_BLOWUPS};
use crate::pbkdf2::{self, Pbkdf2};
use crate::prover::{MigrationAir, Settings, MIN_ROWS};
use crate::sha256::{self, Sha256};

pub const MAGIC: &[u8; 4] = b"PQMS";
const SEED: u64 = 0x5051_4d53;
/// SHA-256 tables a segment may use: 2 compressions a round, 8192 a table at blowup 16.
const SHA_TABLES: usize = 3;
/// Magic, blowup, rounds, from, to, the two commitments and the SHA-256 table count.
const HEAD: usize = 4 + 1 + 12 + 64 + 1;

fn max_log_rows(log_blowup: usize) -> usize {
    24 - 1 - log_blowup
}

fn words(b: &[u8]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

/// What a checked segment proves: the rounds and the commitments at its two ends (zero where there is none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub rounds: usize,
    pub from: usize,
    pub to: usize,
    pub c_in: [u32; 8],
    pub c_out: [u32; 8],
}

fn airs(seg: &Segment, sha_tables: usize) -> Vec<MigrationAir> {
    let pb = Pbkdf2 { rounds: seg.rounds, from: seg.from, to: seg.to, c_in: seg.c_in, c_out: seg.c_out };
    let hashes = 5 * (pb.opens() as usize + pb.closes() as usize);
    let mut v = vec![MigrationAir::Bytes(ByteTable), MigrationAir::Xor(XorTable)];
    v.extend((0..sha_tables).map(|_| MigrationAir::Sha(Sha256::default())));
    v.push(MigrationAir::Pbkdf2(pb));
    v.push(MigrationAir::Blake(Blake2s::new(hashes, MIN_ROWS)));
    v
}

fn public_values(airs: &[MigrationAir]) -> Vec<Vec<F>> {
    airs.iter()
        .map(|a| match a {
            MigrationAir::Pbkdf2(p) => p.public().into_iter().map(F::from_u32).collect(),
            _ => vec![],
        })
        .collect()
}

fn prover_data(config: &Config, log_blowup: usize, airs: &[MigrationAir], degrees: &[usize]) -> Result<ProverData<Config>, String> {
    let budget = crate::prover::lookup_budget(log_blowup);
    let budgets: Vec<usize> = airs.iter().map(|a| if matches!(a, MigrationAir::Pbkdf2(_)) { budget } else { 0 }).collect();
    ProverData::from_airs_and_degrees_with_lookup_budgets(config, airs, degrees, &budgets, log_blowup).map_err(|e| format!("{e:?}"))
}

/// Proves rounds `from` to `to` of `job` (of `s.polyseed_rounds`): from `start` (the state before `from` and its
/// commitment's randomness) unless `from` is 1, to a commitment with randomness `r_out` unless `to` is the last
/// round. Returns the proof and the state after `to`.
pub fn prove(job: &pbkdf2::Job, from: usize, to: usize, start: Option<(pbkdf2::State, [u8; 32])>, r_out: Option<[u8; 32]>, s: &Settings) -> Result<(Vec<u8>, Segment, pbkdf2::State), String> {
    let lb = s.log_blowup;
    if !LOG_BLOWUPS.contains(&lb) {
        return Err("blowup not allowed".into());
    }
    if from == 0 || to < from || to >= s.polyseed_rounds {
        return Err("a segment covers rounds from 1 to before the last".into());
    }
    let c_in = match (from > 1, &start) {
        (true, Some((st, r))) => pbkdf2::commitment_jobs(job, st, r).1,
        (false, None) => [0; 8],
        _ => return Err("a segment after round 1, and only it, starts from a state".into()),
    };
    let r_out = r_out.ok_or("a segment needs the randomness of its commitment")?;
    let end = match &start {
        Some((st, _)) => advance(job, st, to),
        None => pbkdf2::state_after(job, to),
    };
    let c_out = pbkdf2::commitment_jobs(job, &end, &r_out).1;
    let seg = Segment { rounds: s.polyseed_rounds, from, to, c_in, c_out };
    let pb = Pbkdf2 { rounds: seg.rounds, from, to, c_in, c_out };
    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let made = pbkdf2::trace::<F>(&pb, Some(job), &pbkdf2::Ends { start, r_out: Some(r_out) }, MIN_ROWS, &mut counts, &mut xors)?;
    debug_assert_eq!(made.end, end);
    let per_table = (1 << max_log_rows(lb)) / sha256::ROUNDS;
    let used = made.sha.len().div_ceil(per_table).max(1);
    if used > SHA_TABLES {
        return Err("too many rounds for one segment".into());
    }
    let per = made.sha.len().div_ceil(used);
    let mut sha_ts = vec![];
    for i in 0..used {
        sha_ts.push(sha256::trace::<F>(&made.sha[(i * per).min(made.sha.len())..((i + 1) * per).min(made.sha.len())], MIN_ROWS, &mut counts).0);
    }
    let blake_t = blake::trace::<F>(&Blake2s::new(made.blake.len(), MIN_ROWS), &made.blake).0;
    let mut traces = vec![counts.trace::<F>(), xors.trace::<F>()];
    traces.extend(sha_ts);
    traces.push(made.trace);
    traces.push(blake_t);
    if traces.iter().any(|t| t.height() > 1 << max_log_rows(lb)) {
        return Err("a table of the segment is too tall at this blowup".into());
    }
    let airs = airs(&seg, used);
    let queries = s.queries.unwrap_or_else(|| queries_for(lb));
    let fixed = config_seeded(queries, lb, Some(SEED));
    let degrees: Vec<usize> = traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) + 1).collect();
    let data = prover_data(&fixed, lb, &airs, &degrees)?;
    let config = config_seeded(queries, lb, None);
    let pv = public_values(&airs);
    let instances: Vec<_> = airs.iter().zip(&traces).zip(&pv).map(|((air, trace), pv)| StarkInstance { air, trace, public_values: pv.clone() }).collect();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let mut out = MAGIC.to_vec();
    out.push(lb as u8);
    for v in [seg.rounds, from, to] {
        out.extend((v as u32).to_le_bytes());
    }
    out.extend(c_in.iter().chain(&c_out).flat_map(|w| w.to_le_bytes()));
    out.push(used as u8);
    out.extend(traces.iter().map(|t| p3_util::log2_strict_usize(t.height()) as u8));
    out.extend(bincode::serde::encode_to_vec(&proof, bincode::config::standard()).map_err(|e| e.to_string())?);
    Ok((out, seg, end))
}

/// The state after round `to`, from `st`.
fn advance(job: &pbkdf2::Job, st: &pbkdf2::State, to: usize) -> pbkdf2::State {
    let (is, os) = pbkdf2::states(&job.password);
    let mut st = *st;
    while st.round < to {
        let mut m = [0u32; 16];
        m[..8].copy_from_slice(&st.u);
        m[8] = 0x8000_0000;
        m[15] = 768;
        let inner = sha256::compress(is, m);
        let mut om = [0u32; 16];
        om[..8].copy_from_slice(&inner);
        om[8] = 0x8000_0000;
        om[15] = 768;
        let u = sha256::compress(os, om);
        for (i, b) in u.iter().flat_map(|w| w.to_be_bytes()).enumerate() {
            st.acc[i] ^= b;
        }
        st.u = u;
        st.round += 1;
    }
    st
}

/// A segment proof taken apart: everything a verifier, native or in a recursion circuit, needs.
pub struct OpenedSegment {
    /// What the proof proves, if it checks.
    pub segment: Segment,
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

/// Reads a segment proof made for `s.polyseed_rounds` rounds and rebuilds its tables, fixed commitments and
/// settings, without checking the proof.
pub fn open(bytes: &[u8], s: &Settings) -> Result<OpenedSegment, String> {
    if bytes.len() < HEAD || &bytes[..4] != MAGIC {
        return Err("not a segment proof".into());
    }
    let lb = bytes[4] as usize;
    if !LOG_BLOWUPS.contains(&lb) {
        return Err("blowup not allowed".into());
    }
    let u = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let (rounds, from, to) = (u(5), u(9), u(13));
    if rounds != s.polyseed_rounds || from == 0 || to < from || to >= rounds {
        return Err("bad segment rounds".into());
    }
    let c_in = words(&bytes[17..49]);
    let c_out = words(&bytes[49..81]);
    if (from == 1) != (c_in == [0; 8]) {
        return Err("a segment from round 1 opens no commitment, any other one does".into());
    }
    let used = bytes[81] as usize;
    if used == 0 || used > SHA_TABLES {
        return Err("bad SHA-256 table count".into());
    }
    let seg = Segment { rounds, from, to, c_in, c_out };
    let airs = airs(&seg, used);
    let at = HEAD + airs.len();
    if bytes.len() < at {
        return Err("not a segment proof".into());
    }
    let logs = &bytes[HEAD..at];
    if logs.iter().any(|&l| !(8..=max_log_rows(lb) as u8).contains(&l)) {
        return Err("bad table height".into());
    }
    let (proof, _): (BatchProof<Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[at..], bincode::config::standard()).map_err(|e| e.to_string())?;
    let queries = s.queries.unwrap_or_else(|| queries_for(lb));
    let fixed = config_seeded(queries, lb, Some(SEED));
    let degrees: Vec<usize> = logs.iter().map(|&l| l as usize + 1).collect();
    let data = prover_data(&fixed, lb, &airs, &degrees)?;
    let config = config_seeded(queries, lb, None);
    let public_values = public_values(&airs);
    Ok(OpenedSegment { segment: seg, airs, proof, public_values, data, config })
}

/// Checks a segment proof made for `s.polyseed_rounds` rounds, and returns what it proves.
pub fn verify(bytes: &[u8], s: &Settings) -> Result<Segment, String> {
    let o = open(bytes, s)?;
    verify_batch(&o.config, &o.airs, &o.proof, &o.public_values, &o.data.common).map_err(|e| format!("{e:?}"))?;
    Ok(o.segment)
}

/// The polyseed derivation of `batch`, if it has one: (password, salt).
fn polyseed_job(batch: &pq_relation::MigrationBatch) -> Option<pbkdf2::Job> {
    batch.inputs.iter().find_map(|i| {
        let w = &i.witness;
        (i.statement.path == pq_relation::PATH_SEED && w.key_derivation_scheme == pq_relation::kdf::POLYSEED && w.seed_derived.len() >= 64)
            .then(|| pbkdf2::Job { password: w.seed_derived[..32].try_into().unwrap(), salt: w.seed_derived[32..64].try_into().unwrap() })
    })
}

/// The settings a wallet proves `batch` with. A polyseed migration takes blowup 8, unless PQM_LOG_BLOWUP says
/// otherwise: at 16 a segment of 500 rounds needs 10 GB of memory, at 8 about 5, in less time and with larger proofs.
pub fn settings_for(batch: &pq_relation::MigrationBatch) -> Settings {
    let s = Settings::default();
    if polyseed_job(batch).is_some() && std::env::var("PQM_LOG_BLOWUP").is_err() {
        return Settings { log_blowup: 3, ..s };
    }
    s
}

/// Proves `batch` with its polyseed derivation in segments of `piece` rounds: the segment proofs in order, then
/// the migration proof, which proves only the last round: its other tables already take the most memory, so rounds
/// there would raise the peak. A batch with no polyseed migration, or a piece as long as the derivation, gives one
/// migration proof and no segments.
pub fn prove_batch_in_segments(batch: &pq_relation::MigrationBatch, s: &Settings, piece: usize) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    if piece < 2 {
        return Err("a segment has at least two rounds".into());
    }
    let Some(job) = polyseed_job(batch) else {
        return Ok((vec![], crate::prover::prove_migrations(batch, s)?));
    };
    let rounds = s.polyseed_rounds;
    if piece >= rounds {
        return Ok((vec![], crate::prover::prove_migrations(batch, s)?));
    }
    // a segment between two others has at least two rounds, so one left over goes to the migration proof
    let tail_from = if (rounds - 1) % piece == 1 { rounds - 1 } else { rounds };
    let mut rng = rand::rng();
    let mut segments = vec![];
    let mut start: Option<(pbkdf2::State, [u8; 32])> = None;
    let mut from = 1;
    while from < tail_from {
        let to = (from + piece - 1).min(tail_from - 1);
        let r_out: [u8; 32] = rand::RngExt::random(&mut rng);
        let (proof, _, end) = prove(&job, from, to, start, Some(r_out), s)?;
        segments.push(proof);
        start = Some((end, r_out));
        from = to + 1;
    }
    let (st, r) = start.expect("at least one segment");
    let c = pbkdf2::commitment_jobs(&job, &st, &r).1;
    let tail = crate::prover::Tail { from: tail_from, start: st, r, c };
    Ok((segments, crate::prover::prove_migrations_tail(batch, s, Some(&tail))?))
}

/// Checks a migration proof with the segments its polyseed derivation was proved in, and returns what it makes
/// public. The segments must cover rounds 1 to the one before the migration proof's, each opening the commitment
/// the one before it made, the last one's commitment being the one the migration proof opens.
pub fn verify_with_segments(proof: &[u8], segments: &[Vec<u8>], s: &Settings) -> Result<pq_relation::BatchPublic, String> {
    let (public, tail) = crate::prover::verify_migrations_tail(proof, s)?;
    let Some((tail_from, c)) = tail else {
        if !segments.is_empty() {
            return Err("segments for a migration proof that needs none".into());
        }
        return Ok(public);
    };
    if segments.is_empty() {
        return Err("a migration proof that starts its PBKDF2 late needs its segments".into());
    }
    let mut next = 1;
    let mut open = [0u32; 8];
    for bytes in segments {
        let seg = verify(bytes, s)?;
        if seg.from != next || seg.c_in != open {
            return Err("the segments do not chain".into());
        }
        next = seg.to + 1;
        open = seg.c_out;
    }
    if next != tail_from || open != c {
        return Err("the segments do not end where the migration proof starts".into());
    }
    Ok(public)
}

pub const BUNDLE_MAGIC: &[u8; 4] = b"PQMB";

/// Segments and their migration proof as one blob: magic, the segment count, each segment's length and bytes, then
/// the migration proof.
pub fn bundle(segments: &[Vec<u8>], proof: &[u8]) -> Vec<u8> {
    let mut out = BUNDLE_MAGIC.to_vec();
    out.extend((segments.len() as u32).to_le_bytes());
    for s in segments {
        out.extend((s.len() as u32).to_le_bytes());
        out.extend(s);
    }
    out.extend(proof);
    out
}

/// The segments and the migration proof of a bundle.
pub fn unbundle(bytes: &[u8]) -> Result<(Vec<Vec<u8>>, &[u8]), String> {
    if bytes.len() < 8 || &bytes[..4] != BUNDLE_MAGIC {
        return Err("not a bundle".into());
    }
    let n = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    // a derivation has at most one segment a round
    if n == 0 || n > pbkdf2::POLYSEED_ROUNDS {
        return Err("bad segment count".into());
    }
    let mut at = 8;
    let mut segments = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        if bytes.len() < at + 4 {
            return Err("bundle cut short".into());
        }
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        if bytes.len() < at + len {
            return Err("bundle cut short".into());
        }
        segments.push(bytes[at..at + len].to_vec());
        at += len;
    }
    Ok((segments, &bytes[at..]))
}

/// Checks a bundle, or a plain migration proof, and returns what it makes public.
pub fn verify_any(bytes: &[u8], s: &Settings) -> Result<pq_relation::BatchPublic, String> {
    if bytes.starts_with(BUNDLE_MAGIC) {
        let (segments, proof) = unbundle(bytes)?;
        verify_with_segments(proof, &segments, s)
    } else {
        crate::prover::verify_migrations(bytes, s)
    }
}

/// Proves `batch` as one blob: a plain migration proof, or a bundle when its polyseed derivation is split into
/// segments of `piece` rounds.
pub fn prove_any(batch: &pq_relation::MigrationBatch, s: &Settings, piece: usize) -> Result<Vec<u8>, String> {
    let (segments, proof) = prove_batch_in_segments(batch, s, piece)?;
    Ok(if segments.is_empty() { proof } else { bundle(&segments, &proof) })
}
