//! One proof for a block's transfers: every transfer proof checked in one BLAKE2s recursion circuit, and that
//! circuit's run proved (BLAKE2s, degree 8, 131 bits, not hiding: the circuit takes in only the transfer proofs,
//! which are hiding). The same circuit as tests/recursion.rs, where it is measured.
//!
//! The block proof's statement is a BLAKE2s digest of every transfer's public values, then each transfer proof's
//! preprocessed commitment, so its verifier hashes the block's transfers itself: it checks which transfers the block
//! proof covers and that each was proved in the transfer relation.
//!
//! A verifier depends only on the number of transfers (every transfer is proved in one canonical shape). A node makes
//! it once for each number, ahead of time, from sample transfers ([`make_pin`]), and keeps it as a pin: the verifier's
//! relation and preprocessed commitment ([`p3_circuit_prover::batch_stark_prover::VerifierPin`]). Checking a block
//! never builds a circuit.

use p3_circuit::ops::{bytes_to_limbs, ByteHash, DIGEST_LIMBS};
use p3_circuit::{CircuitBuilder, StatementExport};
use p3_circuit_prover::batch_stark_prover::{BatchStarkProof, CircuitVerifier, PreparedCircuitProver, VerifierPin};
use p3_commit::ExtensionMmcs;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_fri::FriParameters;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::pcs::fri::{
    ByteCapTargets, FriVerifierParams, HidingFriProofTargets, InputProofTargets, RecByteHidingMmcs,
    RecExtensionValMmcs, Witness,
};
use p3_recursion::pcs::restore_hiding_fri_query_paths_with;
use p3_recursion::{
    merge_hiding_random_openings, observe_opened_values, replay_uni_stark_transcript,
    verify_p3_uni_proof_circuit_with_challenger, Blake2sFieldChallenger, ObservableCommitment, OpeningTranscript,
    Poseidon2Config, Recursive, StarkVerifierInputsBuilder,
};
use p3_symmetric::CryptographicHasher;
use pq_relation::transfer::TransferPublic;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::prover::{self, Blake2sHash, Challenge as EF, Compress, Config, FieldHash, Mmcs, Opened};
use crate::{TransferAir, F};

type E = String;
fn err(e: impl core::fmt::Debug) -> E {
    format!("{e:?}")
}

/// The block proof's blowup: 8, so 72 queries for 131 bits. A block whose tables are too tall for it takes a smaller
/// one ([`choose_log_blowup`]): 4 (108 queries) or 2 (214 queries).
pub const LOG_BLOWUP: usize = 3;
/// KoalaBear's largest two-adic subgroup: every table's low-degree extension (2^(height bits + blowup bits) points)
/// must fit in it.
pub const TWO_ADICITY: usize = 24;
/// The circuit's ALU packing. A card rebuilds the BLAKE2s table only while the ALU table is shorter: at 14 it is as
/// tall for some blocks.
pub const ALU_LANES: usize = 28;
#[cfg(feature = "gpu")]
fn enable_rebuild() {
    pq_gpu_prover::enable_rebuild_mode();
    // Tables the card rebuilds are handed over as their bus columns alone, not built whole here.
    p3_circuit_prover::batch_stark_prover::set_blake2s_bus_trace(pq_gpu_prover::rebuild_min_rows());
}

/// With the gpu feature, PQ_GPU sends block proofs through pq-gpu-prover: `1` the LDEs, Merkle trees and
/// constraints; `check` the same, with every quotient also computed on the CPU and compared (a difference panics);
/// `resident` with the LDEs kept on the card from commit to opening; `rebuild` the same for tables bigger than the
/// card: the BLAKE2s table rebuilt from its inputs whenever read, other matrices with no room kept in host memory
/// (`rebuild-check` also has the CPU compute those quotients and compare). The proofs are the same either way.
/// False if PQ_GPU asks for none of these.
#[cfg(feature = "gpu")]
fn gpu_setup() -> bool {
    match std::env::var("PQ_GPU").as_deref() {
        Ok("1") => pq_gpu_prover::enable(),
        Ok("check") => {
            pq_gpu_prover::enable();
            pq_gpu_prover::check_quotients(true);
        }
        Ok("resident") => pq_gpu_prover::enable_resident(),
        Ok("rebuild") => enable_rebuild(),
        Ok("rebuild-check") => {
            enable_rebuild();
            pq_gpu_prover::check_device_quotients(true);
        }
        _ => return false,
    }
    true
}

/// Sets up the card if PQ_GPU asks for it, and the CPU's prover otherwise.
fn setup() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        #[cfg(feature = "gpu")]
        if gpu_setup() {
            return;
        }
        table_once();
    });
}

/// For proving on the CPU: the BLAKE2s table, most of a block proof's memory, is made once, where it is committed,
/// and not also as the circuit's trace. The circuit hands over the table's bus columns, which determine the others.
/// The proofs are the same. PQ_WHOLE_TRACE set: not done, for comparison.
pub fn table_once() {
    if std::env::var_os("PQ_WHOLE_TRACE").is_none() {
        p3_batch_stark::gpu_hook::set_trace_expand(Some(table_from_bus));
        p3_circuit_prover::batch_stark_prover::set_blake2s_bus_trace(0);
    }
}

/// Writes the whole BLAKE2s table of a trace that holds only its bus columns.
fn table_from_bus(t: &p3_batch_stark::gpu_hook::TraceSource<'_>, out: &mut [u32]) -> bool {
    const _: () = assert!(size_of::<F>() == size_of::<u32>() && align_of::<F>() == align_of::<u32>());
    // The words are field elements' own (gpu_hook::words made them from the trace), and `out` starts as zeros.
    let (bus, out) = unsafe {
        (
            core::slice::from_raw_parts(t.values.as_ptr().cast::<F>(), t.values.len()),
            core::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<F>(), out.len()),
        )
    };
    p3_circuit_prover::air::Blake2sCompressAir::<F, 8>::trace_from_bus(bus, out)
}

/// The most transfers one block proof holds: its BLAKE2s table reaches KoalaBear's 2^24-point limit past this, even at a
/// blowup of 2 (tests block_sizes, bench/results/block-cache.txt). A bigger block is split ([`plan`]).
pub const MAX_PER_PROOF: usize = 71;
/// The most transfers a block file may list. One proof holds fewer: as many as KoalaBear's two-adic subgroup leaves
/// room for at a blowup of 2 ([`choose_log_blowup`] refuses more; tests block_sizes finds the number).
pub const MAX_BLOCK_TRANSFERS: usize = 256;
/// The largest block proof file a verifier reads (a block of 42 transfers is about 5 MB).
pub const MAX_BLOCK_FILE: usize = 16 << 20;

type RecVal = RecByteHidingMmcs<F, 4, FieldHash, Compress, StdRng>;
type InnerFri =
    HidingFriProofTargets<F, EF, RecExtensionValMmcs<F, EF, 32, RecVal>, InputProofTargets<F, EF, RecVal>, Witness<F>>;

type OuterMmcs = MerkleTreeMmcs<F, u8, FieldHash, Compress, 2, 32>;
/// The block proof's configuration.
pub type OuterConfig = p3_uni_stark::StarkConfig<
    p3_fri::TwoAdicFriPcs<F, p3_dft::Radix2DitParallel<F>, OuterMmcs, ExtensionMmcs<F, EF, OuterMmcs>>,
    EF,
    pq_blake2s_hash::challenger::Blake2sChallenger<F>,
>;
pub type OuterProof = BatchStarkProof<OuterConfig>;

fn outer_mmcs() -> OuterMmcs {
    OuterMmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0)
}

/// The block proof's settings: the transfer proofs' hash, field and security, not hiding.
pub fn outer_config(log_blowup: usize) -> OuterConfig {
    let fri = FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        // ceil(2 (131 - grinding) / log2(blowup)), as the transfer proofs
        num_queries: (2 * (131 - prover::POW_BITS)).div_ceil(log_blowup),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: prover::POW_BITS,
        mmcs: ExtensionMmcs::new(outer_mmcs()),
    };
    p3_uni_stark::StarkConfig::new(
        p3_fri::TwoAdicFriPcs::new(p3_dft::Radix2DitParallel::default(), outer_mmcs(), fri),
        pq_blake2s_hash::challenger::Blake2sChallenger::new(Vec::new()),
    )
}

fn inner_fri() -> FriParameters<ExtensionMmcs<F, EF, Mmcs>> {
    let mmcs = Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), prover::CAP_HEIGHT, StdRng::seed_from_u64(0));
    FriParameters {
        log_blowup: prover::LOG_BLOWUP,
        log_final_poly_len: prover::LOG_FINAL_POLY_LEN,
        max_log_arity: prover::MAX_LOG_ARITY,
        num_queries: prover::QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: prover::POW_BITS,
        mmcs: ExtensionMmcs::new(mmcs),
    }
}

/// The circuit that checks n transfer proofs, built from proofs of the canonical shape.
pub struct BlockCircuit {
    pub circuit: p3_circuit::Circuit<EF>,
    pub schema: p3_circuit::StatementSchema,
    inputs: Vec<StarkVerifierInputsBuilder<Config, ByteCapTargets<F>, InnerFri>>,
}

/// Builds the circuit for these proofs' shapes (their contents are not used).
pub fn circuit(opened: &[Opened]) -> Result<BlockCircuit, E> {
    let config = prover::config();
    let air = TransferAir::new();
    let fri = inner_fri();
    let params = FriVerifierParams::with_mmcs(
        fri.log_blowup,
        fri.log_final_poly_len,
        fri.max_log_arity,
        fri.commit_proof_of_work_bits,
        fri.query_proof_of_work_bits,
        fri.num_queries,
        // unused: the Merkle trees hash with BLAKE2s
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .with_byte_hash(ByteHash::Blake2s);
    let mut b = CircuitBuilder::<EF>::new();
    b.enable_blake2s_compress::<F>();
    b.enable_recompose::<F>(p3_circuit::ops::generate_recompose_trace::<F, EF>);
    let mut inputs = Vec::new();
    for o in opened {
        let i = StarkVerifierInputsBuilder::<Config, ByteCapTargets<F>, InnerFri>::allocate(
            &mut b,
            &o.proof,
            Some(&o.key.commitment),
            o.public_values.len(),
        );
        let challenger = Blake2sFieldChallenger::new::<F, EF>(&mut b).map_err(err)?;
        let ops = verify_p3_uni_proof_circuit_with_challenger::<_, Config, _, InputProofTargets<F, EF, RecVal>, _, _>(
            &config,
            &air,
            &mut b,
            &i.proof_targets,
            &i.air_public_targets,
            &i.preprocessed_commit,
            &params,
            challenger,
        )
        .map_err(err)?;
        if !ops.is_empty() {
            return Err("the transfer verifier left operations unchecked".into());
        }
        inputs.push(i);
    }
    let mut message: Vec<p3_circuit::ExprId> = Vec::new();
    for i in &inputs {
        message.extend(&i.air_public_targets);
    }
    for i in &inputs {
        message.extend(i.preprocessed_commit.as_ref().ok_or("the transfer table has no preprocessed columns")?.to_observation_targets());
    }
    let digest = b.byte_hash_field_elements::<F>(ByteHash::Blake2s, &message).map_err(err)?;
    let exports: Vec<_> = digest.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = b.set_statement_exports::<F>(&exports).map_err(err)?;
    let circuit = b.build().map_err(err)?;
    Ok(BlockCircuit { circuit, schema, inputs })
}

/// The block statement for transfers with these public values, in order.
pub fn statement<'a>(public_values: impl IntoIterator<Item = &'a [F]>) -> Result<Vec<F>, E> {
    let key = prover::stored_key()?;
    let commitment: Vec<F> = <ByteCapTargets<F> as Recursive<EF>>::get_values(&key.commitment)
        .into_iter()
        .map(|v: EF| <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&v)[0])
        .collect();
    let mut values: Vec<F> = Vec::new();
    let mut n = 0;
    for pv in public_values {
        values.extend(pv);
        n += 1;
    }
    for _ in 0..n {
        values.extend(&commitment);
    }
    Ok(FieldHash::new(Blake2sHash)
        .hash_iter(values.iter().copied())
        .chunks(2)
        .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
        .collect())
}

/// The circuit's inputs for these proofs: public, then private (each proof's advice, then its Merkle siblings).
fn inputs(bc: &BlockCircuit, opened: &[Opened]) -> Result<(Vec<EF>, Vec<EF>), E> {
    let config = prover::config();
    let air = TransferAir::new();
    let fri = inner_fri();
    let tree = outer_mmcs();
    let mut public = Vec::new();
    let mut private = Vec::new();
    for (o, i) in opened.iter().zip(&bc.inputs) {
        let commit = Some(o.key.commitment.clone());
        let (p, s) = i.pack_values(&o.public_values, &o.proof, &commit);
        public.extend(p);
        private.extend(s);
        let OpeningTranscript { mut challenger, mut commitments_with_opening_points } =
            replay_uni_stark_transcript(&config, &air, &o.proof, &o.public_values, Some(&o.key.commitment)).map_err(err)?;
        merge_hiding_random_openings::<Config>(&mut commitments_with_opening_points, &o.proof.opening_proof.0).map_err(err)?;
        observe_opened_values::<Config>(&mut challenger, &commitments_with_opening_points, fri.batch_proof_of_work_bits);
        let claims: Vec<_> = commitments_with_opening_points.iter().cloned().map(Into::into).collect();
        let paths = restore_hiding_fri_query_paths_with(
            &fri,
            &Mmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), prover::CAP_HEIGHT, StdRng::seed_from_u64(1)),
            &tree,
            &tree,
            &o.proof.opening_proof.1,
            &mut challenger,
            &claims,
        )
        .map_err(err)?;
        for q in &paths {
            for path in q.input.iter().chain(&q.commit_phase) {
                for sibling in path {
                    let limbs = bytes_to_limbs(sibling);
                    debug_assert_eq!(limbs.len(), DIGEST_LIMBS);
                    private.extend(limbs.into_iter().map(EF::from_u16));
                }
            }
        }
    }
    Ok((public, private))
}

/// The block prover for this circuit: BLAKE2s, degree 8, not hiding.
pub fn prepare(bc: &BlockCircuit, log_blowup: usize, alu_lanes: usize) -> Result<PreparedCircuitProver<OuterConfig>, E> {
    let (p, preprocessors, air_builders) = builder(bc, log_blowup, alu_lanes);
    p.prepare_circuit::<EF, 8>(&bc.circuit, &preprocessors, &air_builders, p3_circuit_prover::ConstraintProfile::Standard)
        .map_err(err)
}

/// The log2 heights of the tables the block prover commits for this circuit.
pub fn table_bits(bc: &BlockCircuit, alu_lanes: usize) -> Result<Vec<usize>, E> {
    let (p, preprocessors, air_builders) = builder(bc, LOG_BLOWUP, alu_lanes);
    p.trace_degree_bits::<EF, 8>(&bc.circuit, &preprocessors, &air_builders, p3_circuit_prover::ConstraintProfile::Standard)
        .map_err(err)
}

/// The largest blowup, up to 2^`max_log_blowup`, that keeps every table's low-degree extension within KoalaBear's
/// two-adic subgroup; Err when even a blowup of 2 does not fit (too many transfers for one block proof). A smaller
/// blowup needs less memory (the prover holds every table and its extension) and makes a bigger proof (more queries).
pub fn choose_log_blowup(bc: &BlockCircuit, alu_lanes: usize, max_log_blowup: usize) -> Result<usize, E> {
    if !(1..=LOG_BLOWUP).contains(&max_log_blowup) {
        return Err(format!("the block blowup is 2, 4 or 8, not {}", 1usize << max_log_blowup));
    }
    let tallest = table_bits(bc, alu_lanes)?.into_iter().max().unwrap_or(0);
    if tallest + 1 > TWO_ADICITY {
        return Err(format!(
            "too many transfers for one block proof: its tallest table has 2^{tallest} rows, and 2^{TWO_ADICITY} is the most \
             points a low-degree extension can have"
        ));
    }
    Ok(max_log_blowup.min(TWO_ADICITY - tallest))
}

type Builders = (
    p3_circuit_prover::batch_stark_prover::BatchStarkProver<OuterConfig>,
    Vec<Box<dyn p3_circuit_prover::common::NpoPreprocessor<F>>>,
    Vec<Box<dyn p3_circuit_prover::common::NpoAirBuilder<OuterConfig, 8>>>,
);

fn builder(bc: &BlockCircuit, log_blowup: usize, alu_lanes: usize) -> Builders {
    use p3_circuit::ops::NpoTypeId;
    use p3_circuit_prover::batch_stark_prover::{
        recompose_air_builders, BatchStarkProver, Blake2sCompressAirBuilder, Blake2sCompressPreprocessor,
        Blake2sCompressProver,
    };
    use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
    use p3_circuit_prover::{
        RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking,
    };
    let schema = &bc.schema;
    let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Blake2sCompressPreprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    // in the order the table provers are registered: BLAKE2s, recompose, statement
    let mut air_builders: Vec<Box<dyn NpoAirBuilder<OuterConfig, 8>>> = vec![Box::new(Blake2sCompressAirBuilder::<8>)];
    air_builders.extend(recompose_air_builders(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<8>::new(schema.clone())));
    // the statement table has one row; FRI needs more than 2^log_final_poly_len
    let packing = TablePacking::new(8, alu_lanes).with_npo_min_height(NpoTypeId::statement(), 32);
    let mut p = BatchStarkProver::new(outer_config(log_blowup)).with_table_packing(packing);
    p.register_table_prover(Box::new(Blake2sCompressProver::<8>));
    p.register_recompose_table::<8>(true);
    p.register_table_prover(Box::new(StatementProver::<8>::new(schema.clone())));
    (p, preprocessors, air_builders)
}

fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, E> {
    bincode::serde::encode_to_vec(v, bincode::config::standard()).map_err(err)
}

fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, E> {
    let (v, used) = bincode::serde::decode_from_slice(b, bincode::config::standard()).map_err(err)?;
    if used != b.len() {
        return Err("trailing bytes".into());
    }
    Ok(v)
}

/// A block proof, made.
pub struct Proved {
    /// The transfers' statements, in order.
    pub publics: Vec<TransferPublic>,
    /// The block proof.
    pub proof: Vec<u8>,
    /// The block statement it proves.
    pub statement: Vec<F>,
    /// Its blowup's log2.
    pub log_blowup: usize,
}

/// How a block of `n` transfers is split into block proofs of at most `max` transfers each: as few proofs as that
/// allows, their sizes as equal as can be (the larger first).
pub fn plan(n: usize, max: usize) -> Vec<usize> {
    if n == 0 || max == 0 {
        return Vec::new();
    }
    let k = n.div_ceil(max);
    (0..k).map(|i| n / k + usize::from(i < n % k)).collect()
}

/// One block proof for these transfer proofs, each checked first. The proof is checked against its statement
/// before it is returned.
pub fn prove(proofs: &[Vec<u8>], log: &mut dyn FnMut(String)) -> Result<Proved, E> {
    BlockProver::new(0).prove(proofs, log)
}

/// The circuit and the prepared prover for one number of transfers.
struct Ready {
    circuit: BlockCircuit,
    log_blowup: usize,
    prepared: PreparedCircuitProver<OuterConfig>,
}

/// A block prover that keeps each number of transfers' circuit and prepared prover for the next block of that size.
/// Every transfer is proved in one canonical shape, so they depend only on the number of transfers; building and
/// preparing them is about half the time of a block proof. Each kept size holds its circuit and the prepared
/// prover's committed tables in memory.
pub struct BlockProver {
    keep: usize,
    max_log_blowup: usize,
    // most recently used last
    ready: Vec<(usize, Ready)>,
}

impl BlockProver {
    /// Keeps the `keep` most recently used sizes (0: builds every time, as [`prove`]).
    pub fn new(keep: usize) -> Self {
        setup();
        Self { keep, max_log_blowup: LOG_BLOWUP, ready: Vec::new() }
    }

    /// Caps the blowup at 2^`log_blowup` (1 to [`LOG_BLOWUP`]): less memory, bigger proofs.
    pub fn with_max_log_blowup(mut self, log_blowup: usize) -> Self {
        self.max_log_blowup = log_blowup;
        self
    }

    /// The numbers of transfers whose circuit and prover are kept, the most recently used last.
    pub fn kept(&self) -> Vec<usize> {
        self.ready.iter().map(|(n, _)| *n).collect()
    }

    fn take(&mut self, opened: &[Opened], log: &mut dyn FnMut(String)) -> Result<Ready, E> {
        let n = opened.len();
        if let Some(i) = self.ready.iter().position(|(m, _)| *m == n) {
            log(format!("circuit and prover for {n} transfers kept from an earlier block"));
            return Ok(self.ready.remove(i).1);
        }
        let t = std::time::Instant::now();
        let circuit = circuit(opened)?;
        log(format!("circuit for {n} transfers built in {:?}", t.elapsed()));
        let t = std::time::Instant::now();
        let log_blowup = choose_log_blowup(&circuit, ALU_LANES, self.max_log_blowup)?;
        let prepared = prepare(&circuit, log_blowup, ALU_LANES)?;
        log(format!("prover prepared in {:?} (blowup {})", t.elapsed(), 1 << log_blowup));
        Ok(Ready { circuit, log_blowup, prepared })
    }

    fn put(&mut self, n: usize, r: Ready) {
        if self.keep == 0 {
            return;
        }
        self.ready.push((n, r));
        while self.ready.len() > self.keep {
            self.ready.remove(0);
        }
    }

    /// Builds and prepares the circuit for blocks of `n` transfers ahead of the first such block, from sample
    /// transfers.
    pub fn warm(&mut self, n: usize, log: &mut dyn FnMut(String)) -> Result<(), E> {
        if n == 0 || n > MAX_BLOCK_TRANSFERS {
            return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
        }
        let opened: Vec<Opened> = (0..n)
            .map(|i| prover::prove(&crate::sample::transfer(1, 2, 1000 + i as u64)).and_then(|p| prover::open(&p)))
            .collect::<Result<_, _>>()?;
        let r = self.take(&opened, log)?;
        self.put(n, r);
        Ok(())
    }

    /// The pin for block proofs of `n` transfers, from the kept prover (prepared first if it is not kept).
    pub fn pin(&mut self, n: usize, log: &mut dyn FnMut(String)) -> Result<Vec<u8>, E> {
        if !self.kept().contains(&n) {
            self.warm(n, log)?;
        }
        let r = &self.ready.iter().find(|(m, _)| *m == n).ok_or("the prover was not kept")?.1;
        encode_pin(r.log_blowup, &r.prepared)
    }

    /// One block proof for these transfer proofs, each checked first. The proof is checked against its statement
    /// before it is returned.
    pub fn prove(&mut self, proofs: &[Vec<u8>], log: &mut dyn FnMut(String)) -> Result<Proved, E> {
        if proofs.is_empty() || proofs.len() > MAX_BLOCK_TRANSFERS {
            return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
        }
        let mut publics = Vec::new();
        let mut opened = Vec::new();
        for (k, p) in proofs.iter().enumerate() {
            publics.push(prover::verify(p).map_err(|e| format!("transfer {k}: {e}"))?);
            opened.push(prover::open(p)?);
        }
        let r = self.take(&opened, log)?;
        let log_blowup = r.log_blowup;
        let result = Self::prove_with(&r, &opened, log);
        // kept whatever the result: a block refused for its transfers leaves the circuit and prover as they were
        self.put(opened.len(), r);
        let (proof, statement) = result?;
        Ok(Proved { publics, proof, statement, log_blowup })
    }

    fn prove_with(r: &Ready, opened: &[Opened], log: &mut dyn FnMut(String)) -> Result<(Vec<u8>, Vec<F>), E> {
        let (public, private) = inputs(&r.circuit, opened)?;
        let t = std::time::Instant::now();
        let mut runner = r.circuit.circuit.runner();
        runner.set_public_inputs(&public).map_err(err)?;
        runner.set_private_inputs(&private).map_err(err)?;
        let traces = runner.run().map_err(|e| format!("a transfer proof does not verify in the circuit: {e:?}"))?;
        log(format!("circuit ran in {:?}", t.elapsed()));
        let t = std::time::Instant::now();
        let outer = r.prepared.prove(&traces).map_err(err)?;
        log(format!("block proof made in {:?}", t.elapsed()));
        let pvs: Vec<Vec<F>> = opened.iter().map(|o| o.public_values.clone()).collect();
        let statement = statement(pvs.iter().map(|v| &v[..]))?;
        r.prepared.verifier().verify(&outer, &statement).map_err(|e| format!("the block proof does not check: {e:?}"))?;
        Ok((encode(&outer)?, statement))
    }
}

/// The pin (the verifier as bytes) for block proofs of `n` transfers, made from sample transfers.
pub fn make_pin(n: usize, max_log_blowup: usize) -> Result<Vec<u8>, E> {
    if n == 0 || n > MAX_BLOCK_TRANSFERS {
        return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
    }
    let opened: Vec<Opened> = (0..n)
        .map(|i| prover::prove(&crate::sample::transfer(1, 2, 1000 + i as u64)).and_then(|p| prover::open(&p)))
        .collect::<Result<_, _>>()?;
    let bc = circuit(&opened)?;
    let log_blowup = choose_log_blowup(&bc, ALU_LANES, max_log_blowup)?;
    let prepared = prepare(&bc, log_blowup, ALU_LANES)?;
    encode_pin(log_blowup, &prepared)
}

/// A pin: the blowup's log2 in one byte, then the verifier (VerifierPin).
fn encode_pin(log_blowup: usize, prepared: &PreparedCircuitProver<OuterConfig>) -> Result<Vec<u8>, E> {
    let mut out = vec![log_blowup as u8];
    out.extend(encode(&prepared.verifier().pin().map_err(err)?)?);
    Ok(out)
}

/// Checks a block proof against a pin and the block statement.
pub fn check(pin: &[u8], proof: &[u8], statement: &[F]) -> Result<(), E> {
    let (&log_blowup, pin) = pin.split_first().ok_or("empty pin")?;
    let log_blowup = log_blowup as usize;
    if !(1..=LOG_BLOWUP).contains(&log_blowup) {
        return Err("not a block verifier pin".into());
    }
    let pin: VerifierPin<OuterConfig> = decode(pin)?;
    let verifier = CircuitVerifier::from_pin(outer_config(log_blowup), pin).map_err(err)?;
    let proof: OuterProof = decode(proof)?;
    proof.validate().map_err(err)?;
    verifier.verify(&proof, statement).map_err(err)
}

/// A block proof file: "PQB1", the blowup's log2 in one byte, u16 count, then for each transfer a u32 length and
/// its statement (TransferPublic::to_bytes), then the block proof.
pub const BLOCK_MAGIC: &[u8; 4] = b"PQB1";

pub fn is_block_proof(b: &[u8]) -> bool {
    b.starts_with(BLOCK_MAGIC)
}

pub fn block_file(log_blowup: usize, publics: &[TransferPublic], proof: &[u8]) -> Vec<u8> {
    let mut out = BLOCK_MAGIC.to_vec();
    out.push(log_blowup as u8);
    out.extend((publics.len() as u16).to_le_bytes());
    for p in publics {
        let b = p.to_bytes();
        out.extend((b.len() as u32).to_le_bytes());
        out.extend(b);
    }
    out.extend(proof);
    out
}

/// The blowup's log2, the transfers' statements and the proof bytes.
pub fn parse_block_file(b: &[u8]) -> Result<(usize, Vec<TransferPublic>, &[u8]), E> {
    if !is_block_proof(b) || b.len() < 7 {
        return Err("not a block proof".into());
    }
    let log_blowup = b[4] as usize;
    if !(1..=LOG_BLOWUP).contains(&log_blowup) {
        return Err("not a block proof: unknown blowup".into());
    }
    let n = u16::from_le_bytes([b[5], b[6]]) as usize;
    if n == 0 || n > MAX_BLOCK_TRANSFERS {
        return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
    }
    let mut at = 7;
    let mut publics = Vec::with_capacity(n);
    for _ in 0..n {
        let len = b.get(at..at + 4).ok_or("short file")?;
        let len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        at += 4;
        let s = b.get(at..at + len).ok_or("short file")?;
        publics.push(TransferPublic::from_bytes(s).ok_or("bad statement")?);
        at += len;
    }
    Ok((log_blowup, publics, &b[at..]))
}

fn pin_path(dir: &std::path::Path, n: usize, log_blowup: usize) -> std::path::PathBuf {
    dir.join(format!("{n}-b{}.pin", 1usize << log_blowup))
}

/// The pin for block proofs of `n` transfers at blowup 2^`log_blowup`, from the pins folder. Pins are made ahead of
/// time ([`store_pin`]), never while checking a block: making one costs as much as building a block's circuit.
pub fn pinned(dir: &std::path::Path, n: usize, log_blowup: usize) -> Result<Vec<u8>, E> {
    if n == 0 || n > MAX_BLOCK_TRANSFERS {
        return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
    }
    let b = 1usize << log_blowup;
    let pin = std::fs::read(pin_path(dir, n, log_blowup))
        .map_err(|_| format!("no verifier for {n} transfers at blowup {b}: make it with --make-pin {n} --blowup {b}"))?;
    if pin.first() != Some(&(log_blowup as u8)) {
        return Err(format!("the pin for {n} transfers is not for blowup {b}"));
    }
    Ok(pin)
}

/// Makes the pin for block proofs of `n` transfers at the largest blowup up to 2^`max_log_blowup` that fits, and
/// stores it in `dir`.
pub fn store_pin(dir: &std::path::Path, n: usize, max_log_blowup: usize) -> Result<Vec<u8>, E> {
    let pin = make_pin(n, max_log_blowup)?;
    std::fs::create_dir_all(dir).map_err(err)?;
    let path = pin_path(dir, n, pin[0] as usize);
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, &pin).map_err(err)?;
    std::fs::rename(&tmp, &path).map_err(err)?;
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two transfers in one block proof, checked with a pin made from other sample transfers; a changed statement,
    /// another transfer's statement and the pin for another number of transfers are refused. Needs tens of GB.
    #[test]
    #[ignore = "needs tens of GB of memory"]
    fn a_block_proof_checks_with_a_pin() {
        let proofs: Vec<Vec<u8>> =
            (0..2).map(|i| prover::prove(&crate::sample::transfer(1, 2, 7 + i)).unwrap()).collect();
        let proved = prove(&proofs, &mut |s| println!("  {s}")).unwrap();
        let pin = make_pin(2, LOG_BLOWUP).unwrap();
        println!("block proof {} bytes, pin {} bytes", proved.proof.len(), pin.len());
        check(&pin, &proved.proof, &proved.statement).unwrap();
        let mut wrong = proved.statement.clone();
        wrong[0] += F::ONE;
        assert!(check(&pin, &proved.proof, &wrong).is_err(), "a changed statement was accepted");
        let other = prover::open(&prover::prove(&crate::sample::transfer(1, 2, 99)).unwrap()).unwrap();
        let first = prover::open(&proofs[0]).unwrap();
        let swapped = statement([&first.public_values[..], &other.public_values[..]]).unwrap();
        assert!(check(&pin, &proved.proof, &swapped).is_err(), "another transfer's statement was accepted");
        assert!(check(&make_pin(1, LOG_BLOWUP).unwrap(), &proved.proof, &proved.statement).is_err(), "the pin for 1 transfer took 2");
        let file = block_file(proved.log_blowup, &proved.publics, &proved.proof);
        let (log_blowup, publics, proof) = parse_block_file(&file).unwrap();
        assert_eq!(log_blowup, proved.log_blowup);
        assert_eq!(publics, proved.publics);
        assert_eq!(proof, &proved.proof[..]);
    }

    #[test]
    fn plan_splits_evenly() {
        assert_eq!(plan(0, 16), Vec::<usize>::new());
        assert_eq!(plan(10, 16), vec![10]);
        assert_eq!(plan(16, 16), vec![16]);
        assert_eq!(plan(17, 16), vec![9, 8]);
        assert_eq!(plan(100, 71), vec![50, 50]);
        assert_eq!(plan(150, 64), vec![50, 50, 50]);
        assert_eq!(plan(143, 71), vec![48, 48, 47]);
        for n in 1..300 {
            for max in 1..80 {
                let p = plan(n, max);
                assert_eq!(p.iter().sum::<usize>(), n);
                assert!(p.iter().all(|&k| k >= 1 && k <= max));
                assert_eq!(p.len(), n.div_ceil(max));
                assert!(p.first().unwrap() - p.last().unwrap() <= 1);
            }
        }
    }

    /// A kept circuit and prover make block proofs for other transfers of the same number, which check with the
    /// pin; another number of transfers in between replaces it when one size is kept. Needs tens of GB.
    #[test]
    #[ignore = "needs tens of GB of memory"]
    fn a_kept_prover_proves_later_blocks() {
        let tx = |seed: u64| prover::prove(&crate::sample::transfer(1, 2, seed)).unwrap();
        let mut logs = Vec::new();
        let mut bp = BlockProver::new(1);
        bp.warm(2, &mut |s| logs.push(s)).unwrap();
        assert_eq!(bp.kept(), vec![2]);
        let pin2 = make_pin(2, LOG_BLOWUP).unwrap();
        let pin1 = make_pin(1, LOG_BLOWUP).unwrap();
        for (seeds, pin) in [(&[11u64, 12][..], &pin2), (&[13, 14][..], &pin2), (&[15][..], &pin1), (&[16, 17][..], &pin2)] {
            logs.clear();
            let proofs: Vec<Vec<u8>> = seeds.iter().map(|&s| tx(s)).collect();
            let proved = bp.prove(&proofs, &mut |s| logs.push(s)).unwrap();
            check(pin, &proved.proof, &proved.statement).unwrap();
            let kept = logs.iter().any(|l| l.contains("kept from an earlier block"));
            println!("{} transfers, kept: {kept}: {}", seeds.len(), logs.join("; "));
            // the first two blocks of 2 find the warmed prover; the block of 1 and the block of 2 after it do not
            assert_eq!(kept, seeds[0] == 11 || seeds[0] == 13, "blocks of {seeds:?}");
            assert_eq!(bp.kept(), vec![seeds.len()]);
        }
        // a block whose transfer does not verify is refused and the kept prover stays
        let mut bad = tx(18);
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(bp.prove(&[bad, tx(19)], &mut |_| ()).is_err());
        assert_eq!(bp.kept(), vec![2]);
    }

    /// For each size in PQB_SIZES (default "16,42"), the tables' heights and the blowup a block proof of that many
    /// transfers takes, or why none fits; nothing is proved.
    #[test]
    #[ignore = "a measurement: builds large circuits"]
    fn block_sizes() {
        let sizes = std::env::var("PQB_SIZES").unwrap_or_else(|_| "16,42".into());
        for n in sizes.split(',').map(|v| v.trim().parse::<usize>().unwrap()) {
            let opened: Vec<Opened> = (0..n)
                .map(|i| prover::open(&prover::prove(&crate::sample::transfer(1, 2, 3000 + i as u64)).unwrap()).unwrap())
                .collect();
            let t = std::time::Instant::now();
            let bc = circuit(&opened).unwrap();
            let bits = table_bits(&bc, ALU_LANES).unwrap();
            match choose_log_blowup(&bc, ALU_LANES, LOG_BLOWUP) {
                Ok(lb) => println!("{n} transfers: table heights 2^{bits:?}, blowup {} ({:?})", 1 << lb, t.elapsed()),
                Err(e) => println!("{n} transfers: table heights 2^{bits:?}, {e} ({:?})", t.elapsed()),
            }
        }
    }

    /// Times two blocks of PQB_TRANSFERS transfers (default 16) through one kept prover: the first builds and
    /// prepares, the second reuses them.
    #[test]
    #[ignore = "a measurement: needs tens of GB of memory"]
    fn kept_prover_timing() {
        let n: u64 = std::env::var("PQB_TRANSFERS").ok().and_then(|v| v.parse().ok()).unwrap_or(16);
        let lb = std::env::var("PQB_MAX_BLOWUP").ok().and_then(|v| v.parse::<usize>().ok()).map_or(LOG_BLOWUP, |b| b.trailing_zeros() as usize);
        let mut bp = BlockProver::new(1).with_max_log_blowup(lb);
        let t = std::time::Instant::now();
        let pin = bp.pin(n as usize, &mut |s| println!("  {s}")).unwrap();
        println!("prover prepared and pin made ahead of the first block: {:?}", t.elapsed());
        for round in 0..2u64 {
            let proofs: Vec<Vec<u8>> =
                (0..n).map(|i| prover::prove(&crate::sample::transfer(1, 2, 5000 + round * 1000 + i)).unwrap()).collect();
            // PQB_REQUESTS=DIR also saves the transfers as requests, to feed pq-block-aggregate
            if let Ok(dir) = std::env::var("PQB_REQUESTS") {
                for (i, p) in proofs.iter().enumerate() {
                    let r = format!("{{\"params\":{{\"proof\":\"{}\",\"notes\":[]}}}}", hex::encode(p));
                    std::fs::write(format!("{dir}/r{round}-{i}.json"), r).unwrap();
                }
            }
            let t = std::time::Instant::now();
            let proved = bp.prove(&proofs, &mut |s| println!("  {s}")).unwrap();
            let total = t.elapsed();
            check(&pin, &proved.proof, &proved.statement).unwrap();
            println!("block {} of {n} transfers: {:?} in all, {} bytes, checked with the pin", round + 1, total, proved.proof.len());
        }
    }
}
