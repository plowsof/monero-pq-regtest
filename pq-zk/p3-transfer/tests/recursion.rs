//! Transfer proofs verified in a BLAKE2s recursion circuit, and that circuit's run proved: a block proof.
//!
//! PQT_TRANSFERS=n verifies n transfer proofs in one circuit (default 1). PQT_PROVE_OUTER=1 also proves the run
//! (BLAKE2s, degree 8, 128 bits, not hiding: the circuit takes in only the transfer proofs, which are hiding);
//! PQT_OUTER_LOG_BLOWUP picks its blowup (default 3), PQT_ALU_LANES its ALU packing (default 14). PQT_TRACE=1
//! prints the time of each proving step.
//!
//! PQT_BLOCKS=k (day proof, default 2) makes k such block proofs of PQT_TRANSFERS transfers each and verifies them
//! in one more circuit, whose run is proved too (PQT_DAY_LOG_BLOWUP, default 3): a day proof.
//!
//! The outer proof's statement is a BLAKE2s digest (the proofs' leaf hash) of every transfer's public values, then
//! each proof's preprocessed commitment: its verifier hashes the block's transfers itself, so it checks which
//! transfers the block proof covers and that each was proved in the transfer relation.
#![cfg(feature = "d8")]

use p3_circuit::ops::{bytes_to_limbs, ByteHash, NpoTypeId, DIGEST_LIMBS};
use p3_circuit::{CircuitBuilder, StatementExport};
use p3_commit::ExtensionMmcs;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_symmetric::CryptographicHasher;
use p3_fri::FriParameters;
use p3_lookup::logup::LogUpGadget;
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
use pq_p3_transfer::prover::{self, Blake2sHash, Challenge as EF, Compress, Config, FieldHash, Mmcs};
use pq_p3_transfer::{sample, TransferAir, F};
use rand::rngs::StdRng;
use rand::SeedableRng;

type RecVal = RecByteHidingMmcs<F, 4, FieldHash, Compress, StdRng>;
type InnerFri =
    HidingFriProofTargets<F, EF, RecExtensionValMmcs<F, EF, 32, RecVal>, InputProofTargets<F, EF, RecVal>, Witness<F>>;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn fri() -> FriParameters<ExtensionMmcs<F, EF, Mmcs>> {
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

type OuterMmcs = MerkleTreeMmcs<F, u8, FieldHash, Compress, 2, 32>;
// the outer proofs' DFT: Radix2DitParallel unless a dft-* feature picks another, to compare them
#[cfg(feature = "dft-dit")]
type OuterDft = p3_dft::Radix2Dit<F>;
#[cfg(feature = "dft-bowers")]
type OuterDft = p3_dft::Radix2Bowers;
#[cfg(feature = "dft-small-batch")]
type OuterDft = p3_dft::Radix2DFTSmallBatch<F>;
#[cfg(feature = "dft-recursive")]
type OuterDft = p3_monty_31::dft::RecursiveDft<F>;
#[cfg(not(any(feature = "dft-dit", feature = "dft-bowers", feature = "dft-small-batch", feature = "dft-recursive")))]
type OuterDft = p3_dft::Radix2DitParallel<F>;
type OuterConfig = p3_uni_stark::StarkConfig<
    p3_fri::TwoAdicFriPcs<F, OuterDft, OuterMmcs, ExtensionMmcs<F, EF, OuterMmcs>>,
    EF,
    pq_blake2s_hash::challenger::Blake2sChallenger<F>,
>;

fn outer_mmcs() -> OuterMmcs {
    OuterMmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0)
}

/// The outer proof's FRI settings: the transfer proofs' hash, field and security, not hiding.
fn outer_fri(log_blowup: usize) -> FriParameters<ExtensionMmcs<F, EF, OuterMmcs>> {
    FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        // ceil(2 (131 - grinding) / log2(blowup)), as the transfer proofs
        num_queries: (2 * (131 - prover::POW_BITS)).div_ceil(log_blowup),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: prover::POW_BITS,
        mmcs: ExtensionMmcs::new(outer_mmcs()),
    }
}

fn outer_config(log_blowup: usize) -> OuterConfig {
    p3_uni_stark::StarkConfig::new(
        p3_fri::TwoAdicFriPcs::new(OuterDft::default(), outer_mmcs(), outer_fri(log_blowup)),
        pq_blake2s_hash::challenger::Blake2sChallenger::new(Vec::new()),
    )
}

/// n transfer proofs (sample seeds from `seed`) verified in one BLAKE2s recursion circuit, its statement and inputs.
struct Block {
    circuit: p3_circuit::Circuit<EF>,
    schema: p3_circuit::StatementSchema,
    statement: Vec<F>,
    public: Vec<EF>,
    private: Vec<EF>,
    advice: usize,
    siblings: usize,
    proof_len: usize,
    proved: std::time::Duration,
    built: std::time::Duration,
}

impl Block {
    fn run(&self, private: &[EF]) -> Result<p3_circuit::Traces<EF>, String> {
        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&self.public).unwrap();
        runner.set_private_inputs(private).map_err(|e| format!("{e:?}"))?;
        runner.run().map_err(|e| format!("{e:?}"))
    }
}

fn block(n: usize, seed: u64) -> Block {
    let start = std::time::Instant::now();
    let proofs: Vec<Vec<u8>> =
        (0..n).map(|i| prover::prove(&sample::transfer(1, 2, seed + i as u64)).expect("a transfer proves")).collect();
    let proved = start.elapsed();
    let opened: Vec<_> = proofs.iter().map(|p| prover::open(p).expect("the proof reads")).collect();
    let config = prover::config();
    let air = TransferAir::new();
    let fri = fri();

    let start = std::time::Instant::now();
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
    let mut all_inputs = Vec::new();
    for o in &opened {
        let inputs = StarkVerifierInputsBuilder::<Config, ByteCapTargets<F>, InnerFri>::allocate(
            &mut b,
            &o.proof,
            Some(&o.key.commitment),
            o.public_values.len(),
        );
        let challenger = Blake2sFieldChallenger::new::<F, EF>(&mut b).unwrap();
        let op_ids = verify_p3_uni_proof_circuit_with_challenger::<_, Config, _, InputProofTargets<F, EF, RecVal>, _, _>(
            &config,
            &air,
            &mut b,
            &inputs.proof_targets,
            &inputs.air_public_targets,
            &inputs.preprocessed_commit,
            &params,
            challenger,
        )
        .unwrap();
        assert!(op_ids.is_empty());
        all_inputs.push(inputs);
    }
    // the statement: a digest of each transfer's public values, then each one's preprocessed commitment
    let mut message: Vec<p3_circuit::ExprId> = Vec::new();
    let mut values: Vec<F> = Vec::new();
    for (o, inputs) in opened.iter().zip(&all_inputs) {
        message.extend(&inputs.air_public_targets);
        values.extend(&o.public_values);
    }
    // each proof's preprocessed commitment, so all of them are the transfer relation's
    let commitment: Vec<F> = <ByteCapTargets<F> as Recursive<EF>>::get_values(&opened[0].key.commitment)
        .into_iter()
        .map(|v: EF| <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&v)[0])
        .collect();
    for inputs in &all_inputs {
        message.extend(inputs.preprocessed_commit.as_ref().expect("the transfer table has preprocessed columns").to_observation_targets());
        values.extend(&commitment);
    }
    let digest = b.byte_hash_field_elements::<F>(ByteHash::Blake2s, &message).unwrap();
    let exports: Vec<_> = digest.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = b.set_statement_exports::<F>(&exports).unwrap();
    let statement: Vec<F> = FieldHash::new(Blake2sHash)
        .hash_iter(values.iter().copied())
        .chunks(2)
        .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
        .collect();
    let circuit = b.build().unwrap();
    let built = start.elapsed();

    // each proof's private inputs (its advice, then its siblings) in the order the circuit allocated them
    let tree = OuterMmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0);
    let mut public = Vec::new();
    let mut private = Vec::new();
    let mut advice = 0;
    let mut siblings = 0;
    for (k, (o, inputs)) in opened.iter().zip(&all_inputs).enumerate() {
        let commit = Some(o.key.commitment.clone());
        let (pub_k, priv_k) = inputs.pack_values(&o.public_values, &o.proof, &commit);
        public.extend(pub_k);
        private.extend(priv_k);
        if k == 0 {
            advice = private.len();
        }
        let OpeningTranscript { mut challenger, mut commitments_with_opening_points } =
            replay_uni_stark_transcript(&config, &air, &o.proof, &o.public_values, Some(&o.key.commitment))
                .expect("the transcript replays");
        merge_hiding_random_openings::<Config>(&mut commitments_with_opening_points, &o.proof.opening_proof.0)
            .expect("the random openings match");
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
        .expect("the salted paths restore");
        let before = private.len();
        for q in &paths {
            for path in q.input.iter().chain(&q.commit_phase) {
                for sibling in path {
                    private.extend(bytes_to_limbs(sibling).into_iter().map(EF::from_u16));
                }
            }
        }
        siblings += (private.len() - before) / DIGEST_LIMBS;
    }

    Block { circuit, schema, statement, public, private, advice, siblings, proof_len: proofs[0].len(), proved, built }
}

/// The outer prover for a circuit with this statement: BLAKE2s, degree 8, not hiding.
fn prepare(
    circuit: &p3_circuit::Circuit<EF>,
    schema: &p3_circuit::StatementSchema,
    log_blowup: usize,
) -> p3_circuit_prover::batch_stark_prover::PreparedCircuitProver<OuterConfig> {
    use p3_circuit_prover::batch_stark_prover::{
        recompose_air_builders, BatchStarkProver, Blake2sCompressAirBuilder, Blake2sCompressPreprocessor,
        Blake2sCompressProver,
    };
    use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
    use p3_circuit_prover::{
        ConstraintProfile, RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver,
        TablePacking,
    };
    // PQT_TRACE=1: also the time of every proving step (Plonky3's spans), not only the table sizes; PQT_TRACE=debug
    // (or any filter) for finer steps
    let trace = std::env::var("PQT_TRACE").ok();
    let filter = match trace.as_deref() {
        None => "table_rows=info",
        Some("1") => "info",
        Some(f) => f,
    };
    let trace = trace.is_some();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_span_events(if trace {
            tracing_subscriber::fmt::format::FmtSpan::CLOSE
        } else {
            tracing_subscriber::fmt::format::FmtSpan::NONE
        })
        .try_init();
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
    let packing = TablePacking::new(8, env("PQT_ALU_LANES", 14)).with_npo_min_height(NpoTypeId::statement(), 32);
    let mut prover = BatchStarkProver::new(outer_config(log_blowup)).with_table_packing(packing);
    prover.register_table_prover(Box::new(Blake2sCompressProver::<8>));
    prover.register_recompose_table::<8>(true);
    prover.register_table_prover(Box::new(StatementProver::<8>::new(schema.clone())));
    prover.prepare_circuit::<EF, 8>(circuit, &preprocessors, &air_builders, ConstraintProfile::Standard).unwrap()
}

fn size<T: serde::Serialize>(proof: &T) -> usize {
    bincode::serde::encode_to_vec(proof, bincode::config::standard()).map(|v| v.len()).unwrap_or(0)
}

#[test]
#[ignore = "needs tens of GB of memory"]
fn transfer_proofs_verify_in_a_recursion_circuit() {
    let n = env("PQT_TRANSFERS", 1);
    let blk = block(n, 100);
    let start = std::time::Instant::now();
    let traces = blk.run(&blk.private).expect("the transfer proofs verify in the circuit");
    let ran = start.elapsed();
    let compressions = traces.non_primitive_traces.get(&NpoTypeId::blake2s_compress()).map_or(0, |t| t.rows());
    println!(
        "{n} transfer proof(s) of {} bytes (proved in {:?}): circuit built in {:?}, ran in {ran:?}; \
         {} sibling digests, {compressions} BLAKE2s compressions; alu {} ops, witness {}",
        blk.proof_len,
        blk.proved,
        blk.built,
        blk.siblings,
        traces.alu_trace.values.len(),
        traces.witness_trace.index.len()
    );
    let exported = traces
        .non_primitive_trace::<p3_circuit::ops::StatementTrace<F>>(&NpoTypeId::statement())
        .expect("the circuit exports a statement");
    assert_eq!(exported.values, blk.statement, "the circuit's statement is the host's digest");
    let mut bad = blk.private.clone();
    bad[blk.advice] += EF::ONE;
    assert!(blk.run(&bad).is_err(), "a changed sibling verified");

    if std::env::var("PQT_PROVE_OUTER").is_ok() {
        gpu_on();
        let statement = &blk.statement;
        let start = std::time::Instant::now();
        let prepared = prepare(&blk.circuit, &blk.schema, env("PQT_OUTER_LOG_BLOWUP", 3));
        let prepared_in = start.elapsed();
        let start = std::time::Instant::now();
        let outer = prepared.prove(&traces).unwrap();
        let proved_in = start.elapsed();
        let start = std::time::Instant::now();
        prepared.verifier().verify(&outer, statement).unwrap();
        let checked_in = start.elapsed();
        let mut wrong = statement.clone();
        wrong[0] += F::ONE;
        assert!(prepared.verifier().verify(&outer, &wrong).is_err(), "a changed statement verified");
        println!(
            "outer proof (blake2s, {n} transfers): prepared in {prepared_in:?}, proved in {proved_in:?}, checked in {checked_in:?}, \
             {} bytes; statement {} values",
            size(&outer),
            statement.len()
        );
        gpu_report();
    }
}

/// PQT_GPU=1 (with the gpu feature) runs the outer proofs through pq-gpu-prover; PQT_GPU=check also has the CPU
/// compute every quotient the hook makes and panics on a difference. PQT_GPU=rebuild keeps the proof on the card,
/// the BLAKE2s table rebuilt from its inputs whenever read and matrices with no room in host memory;
/// PQT_GPU=rebuild-check also has the CPU compute those quotients and compare.
/// PQT_TABLE_ONCE=1 (with the block feature), for no card: the BLAKE2s table in memory once, not twice.
fn gpu_on() {
    #[cfg(feature = "block")]
    if std::env::var_os("PQT_TABLE_ONCE").is_some() {
        pq_p3_transfer::block::table_once();
    }
    #[cfg(feature = "gpu")]
    if let Ok(v) = std::env::var("PQT_GPU") {
        match v.as_str() {
            "rebuild" | "rebuild-check" => {
                pq_gpu_prover::enable_rebuild_mode();
                // PQT_WHOLE_TABLE set: the circuit still hands over whole BLAKE2s tables, for comparison
                if std::env::var_os("PQT_WHOLE_TABLE").is_none() {
                    p3_circuit_prover::batch_stark_prover::set_blake2s_bus_trace(pq_gpu_prover::rebuild_min_rows());
                }
            }
            _ => pq_gpu_prover::enable(),
        }
        if v == "check" {
            pq_gpu_prover::check_quotients(true);
        }
        if v == "rebuild-check" {
            pq_gpu_prover::check_device_quotients(true);
        }
        println!("outer proofs through pq-gpu-prover, on the GPU: {}", pq_gpu_prover::is_gpu());
    }
}

fn gpu_report() {
    #[cfg(feature = "gpu")]
    if std::env::var("PQT_GPU").is_ok() {
        let (ldes, trees) = pq_gpu_prover::calls();
        let (quotients, seconds) = pq_gpu_prover::quotients();
        let [t_lde, t_stage, t_tree, t_wait] = pq_gpu_prover::times();
        println!(
            "pq-gpu-prover: {ldes} LDEs ({} in column slices), {trees} trees ({} with leaves from the slices), \
             {quotients} quotients ({seconds:.2} s), {} handed back to the CPU; seconds summed over threads: LDE \
             {t_lde:.1}, tree rows gathered {t_stage:.1}, tree {t_tree:.1}, waiting for a slot {t_wait:.1}",
            pq_gpu_prover::sliced_ldes(),
            pq_gpu_prover::trees_with_given_leaves(),
            pq_gpu_prover::fallbacks()
        );
        let [commits, declined, downloads, reduces, peak] = pq_gpu_prover::resident_stats();
        let (rebuilt, passes, rebuild_s) = pq_gpu_prover::rebuild_stats();
        println!(
            "pq-gpu-prover: {commits} commits kept on the card ({declined} declined, {} matrices in host memory, \
             peak {:.1} GB on the card), {downloads} matrices copied back, {reduces} reductions there; {rebuilt} \
             BLAKE2s tables rebuilt from inputs, {passes} passes over them ({rebuild_s:.2} s)",
            pq_gpu_prover::host_backed_mats(),
            peak as f64 / 1e9
        );
        if pq_gpu_prover::quotients_checked() > 0 {
            println!("pq-gpu-prover: {} quotients equal to the CPU's", pq_gpu_prover::quotients_checked());
        }
    }
}

type BlockVal = p3_recursion::pcs::fri::RecByteMmcs<F, FieldHash, Compress>;
type BlockFri = p3_recursion::pcs::fri::FriProofTargets<
    F,
    EF,
    RecExtensionValMmcs<F, EF, 32, BlockVal>,
    InputProofTargets<F, EF, BlockVal>,
    Witness<F>,
>;
type OuterProof = p3_circuit_prover::batch_stark_prover::BatchStarkProof<OuterConfig>;
type OuterVerifier = p3_circuit_prover::batch_stark_prover::CircuitVerifier<OuterConfig>;
type Prepared = p3_circuit_prover::batch_stark_prover::PreparedCircuitProver<OuterConfig>;

/// An outer proof to fold: which kind of circuit made it (an index into the kinds), its statement and the proof.
struct Node {
    kind: usize,
    statement: Vec<F>,
    proof: OuterProof,
}

/// A kind of outer proof: the retained verifier of the circuit that made it, and its blowup.
struct Kind {
    verifier: OuterVerifier,
    log_blowup: usize,
}

/// A circuit verifying a group of outer proofs of given kinds, built and prepared once for that shape.
struct FoldCircuit {
    circuit: p3_circuit::Circuit<EF>,
    inputs: Vec<p3_recursion::BatchStarkVerifierInputsBuilder<OuterConfig, ByteCapTargets<F>, BlockFri>>,
    prepared: Prepared,
    built: std::time::Duration,
    prepared_in: std::time::Duration,
}

/// Every child checked against its statement, the relation taken from its kind's retained verifier (not from the
/// proof); the circuit exports a BLAKE2s digest of every child's public values, then each one's preprocessed
/// commitment.
fn fold_circuit(kinds: &[Kind], children: &[&Node], log_blowup: usize) -> FoldCircuit {
    let start = std::time::Instant::now();
    let mut b = CircuitBuilder::<EF>::new();
    b.enable_blake2s_compress::<F>();
    b.enable_recompose::<F>(p3_circuit::ops::generate_recompose_trace::<F, EF>);
    let mut inputs = Vec::new();
    for c in children {
        let kind = &kinds[c.kind];
        let fri = outer_fri(kind.log_blowup);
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
        let challenger = Blake2sFieldChallenger::new::<F, EF>(&mut b).unwrap();
        let (i, op_ids) = p3_recursion::verify_trusted_p3_batch_proof_circuit_with_challenger::<
            OuterConfig,
            ByteCapTargets<F>,
            InputProofTargets<F, EF, BlockVal>,
            BlockFri,
            LogUpGadget,
            _,
            8,
        >(&kind.verifier, &mut b, &c.proof, &c.statement, &params, &LogUpGadget::new(), challenger)
        .unwrap();
        assert!(op_ids.is_empty());
        inputs.push(i);
    }
    let mut message: Vec<p3_circuit::ExprId> = Vec::new();
    for i in &inputs {
        message.extend(i.air_public_targets.iter().flatten());
        let commitment = i.common_data.preprocessed_commitment().expect("the circuit has preprocessed columns");
        message.extend(ObservableCommitment::to_observation_targets(commitment));
    }
    let digest = b.byte_hash_field_elements::<F>(ByteHash::Blake2s, &message).unwrap();
    let exports: Vec<_> = digest.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = b.set_statement_exports::<F>(&exports).unwrap();
    let circuit = b.build().unwrap();
    let built = start.elapsed();
    let start = std::time::Instant::now();
    let prepared = prepare(&circuit, &schema, log_blowup);
    FoldCircuit { circuit, inputs, prepared, built, prepared_in: start.elapsed() }
}

/// The host's digest of the children, as the fold circuit computes it.
fn fold_statement(kinds: &[Kind], children: &[&Node]) -> Vec<F> {
    let mut values: Vec<F> = Vec::new();
    for c in children {
        let verifier = &kinds[c.kind].verifier;
        let tables = p3_recursion::verifier::trusted_batch_tables::<OuterConfig, 8>(verifier, &c.statement).unwrap();
        values.extend(tables.public_values.iter().flatten());
        values.extend(
            <p3_recursion::CommonDataTargets<OuterConfig, ByteCapTargets<F>> as Recursive<EF>>::get_values(
                verifier.common_data(),
            )
            .into_iter()
            .map(|v| <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&v)[0]),
        );
    }
    FieldHash::new(Blake2sHash)
        .hash_iter(values.iter().copied())
        .chunks(2)
        .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
        .collect()
}

/// The fold circuit's public and private inputs for these children (each child's advice, then its siblings), and
/// where the first child's siblings start.
fn fold_inputs(kinds: &[Kind], fc: &FoldCircuit, children: &[&Node]) -> (Vec<EF>, Vec<EF>, usize) {
    let tree = outer_mmcs();
    let mut public = Vec::new();
    let mut private = Vec::new();
    let mut advice = 0;
    for (j, (c, inputs)) in children.iter().zip(&fc.inputs).enumerate() {
        let kind = &kinds[c.kind];
        let fri = outer_fri(kind.log_blowup);
        let tables = p3_recursion::verifier::trusted_batch_tables::<OuterConfig, 8>(&kind.verifier, &c.statement).unwrap();
        let (pub_j, priv_j) = inputs.pack_values(&tables.public_values, &c.proof.proof, kind.verifier.common_data());
        public.extend(pub_j);
        private.extend(priv_j);
        if j == 0 {
            advice = private.len();
        }
        let OpeningTranscript { mut challenger, commitments_with_opening_points } =
            p3_recursion::replay_trusted_batch_layer_transcript::<OuterConfig, 8>(&kind.verifier, &c.proof, &c.statement)
                .expect("the transcript replays");
        observe_opened_values::<OuterConfig>(&mut challenger, &commitments_with_opening_points, fri.batch_proof_of_work_bits);
        let claims: Vec<_> = commitments_with_opening_points.iter().cloned().map(Into::into).collect();
        let paths = p3_recursion::pcs::restore_fri_query_paths_with(
            &fri,
            &tree,
            &tree,
            &c.proof.proof.opening_proof,
            &mut challenger,
            &claims,
        )
        .expect("the paths restore");
        for q in &paths {
            for path in q.input.iter().chain(&q.commit_phase) {
                for sibling in path {
                    private.extend(bytes_to_limbs(sibling).into_iter().map(EF::from_u16));
                }
            }
        }
    }
    (public, private, advice)
}

fn run_circuit(circuit: &p3_circuit::Circuit<EF>, public: &[EF], private: &[EF]) -> Result<p3_circuit::Traces<EF>, String> {
    let mut runner = circuit.runner();
    runner.set_public_inputs(public).unwrap();
    runner.set_private_inputs(private).map_err(|e| format!("{e:?}"))?;
    runner.run().map_err(|e| format!("{e:?}"))
}

fn compressions(traces: &p3_circuit::Traces<EF>) -> usize {
    traces.non_primitive_traces.get(&NpoTypeId::blake2s_compress()).map_or(0, |t| t.rows())
}

#[test]
#[ignore = "needs tens of GB of memory"]
fn block_proofs_fold_into_a_day_proof() {
    let k = env("PQT_BLOCKS", 2);
    let n = env("PQT_TRANSFERS", 1);
    let block_lb = env("PQT_OUTER_LOG_BLOWUP", 3);
    let day_lb = env("PQT_DAY_LOG_BLOWUP", 3);
    gpu_on();

    // k block proofs: the same circuit shape, other transfers
    let start = std::time::Instant::now();
    let mut blocks = Vec::new();
    let mut prepared: Option<Prepared> = None;
    for j in 0..k {
        let blk = block(n, 1000 * (j as u64 + 1));
        let traces = blk.run(&blk.private).expect("the transfer proofs verify in the circuit");
        let p = prepared.get_or_insert_with(|| prepare(&blk.circuit, &blk.schema, block_lb));
        let t = std::time::Instant::now();
        let proof = p.prove(&traces).unwrap();
        let proved_in = t.elapsed();
        p.verifier().verify(&proof, &blk.statement).unwrap();
        println!("block {j}: {n} transfers, outer proof {} bytes, proved in {proved_in:?}", size(&proof));
        blocks.push(Node { kind: 0, statement: blk.statement, proof });
    }
    let blocks_in = start.elapsed();
    let kinds = vec![Kind { verifier: prepared.expect("at least one block").verifier(), log_blowup: block_lb }];

    // the day circuit
    let children: Vec<&Node> = blocks.iter().collect();
    let fc = fold_circuit(&kinds, &children, day_lb);
    let day_statement = fold_statement(&kinds, &children);
    let (public, private, advice) = fold_inputs(&kinds, &fc, &children);
    let start = std::time::Instant::now();
    let traces = run_circuit(&fc.circuit, &public, &private).expect("the block proofs verify in the day circuit");
    let ran = start.elapsed();
    println!(
        "day circuit, {k} blocks of {n} transfers (blocks made in {blocks_in:?}): built in {:?}, ran in {ran:?}; \
         {} BLAKE2s compressions; alu {} ops, witness {}",
        fc.built,
        compressions(&traces),
        traces.alu_trace.values.len(),
        traces.witness_trace.index.len()
    );
    let exported = traces
        .non_primitive_trace::<p3_circuit::ops::StatementTrace<F>>(&NpoTypeId::statement())
        .expect("the day circuit exports a statement");
    assert_eq!(exported.values, day_statement, "the day circuit's statement is the host's digest");
    let mut bad = private.clone();
    bad[advice] += EF::ONE;
    assert!(run_circuit(&fc.circuit, &public, &bad).is_err(), "a changed sibling verified");

    if std::env::var("PQT_PROVE_OUTER").is_ok() {
        let start = std::time::Instant::now();
        let proof = fc.prepared.prove(&traces).unwrap();
        let proved_in = start.elapsed();
        let start = std::time::Instant::now();
        fc.prepared.verifier().verify(&proof, &day_statement).unwrap();
        let checked_in = start.elapsed();
        let mut wrong = day_statement.clone();
        wrong[0] += F::ONE;
        assert!(fc.prepared.verifier().verify(&proof, &wrong).is_err(), "a changed day statement verified");
        let inputs: usize = blocks.iter().map(|b| size(&b.proof)).sum();
        println!(
            "day proof (blake2s, {k} blocks of {n} transfers, blowup 2^{day_lb}): prepared in {:?}, \
             proved in {proved_in:?}, checked in {checked_in:?}, {} bytes (block proofs {inputs} bytes in all)",
            fc.prepared_in,
            size(&proof)
        );
        gpu_report();
    }
}

/// Run `f` on every item, `par` at a time, keeping the order.
fn in_parallel<T: Send, R: Send>(items: Vec<T>, par: usize, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    let mut out = Vec::with_capacity(items.len());
    let mut items = items.into_iter().peekable();
    while items.peek().is_some() {
        let chunk: Vec<T> = items.by_ref().take(par.max(1)).collect();
        let f = &f;
        out.extend(std::thread::scope(|s| {
            let handles: Vec<_> = chunk.into_iter().map(|t| s.spawn(move || f(t))).collect();
            handles.into_iter().map(|h| h.join().expect("a fold panicked")).collect::<Vec<R>>()
        }));
    }
    out
}

/// PQT_TRANSFERS transfer proofs (default 42) folded as a tree: groups of PQT_ARITY (default 2) transfer proofs
/// into leaf proofs (blowup PQT_OUTER_LOG_BLOWUP), then groups of PQT_ARITY proofs into one, level by level (blowup
/// PQT_FOLD_LOG_BLOWUP, default 3), until one is left. A proof left over at a level goes up unchanged. Each circuit
/// shape is built and prepared once and kept; the folds of a level run PQT_PARALLEL at a time (default 1). Every
/// fold is checked against its statement, natively, as it is made.
#[test]
#[ignore = "needs tens of GB of memory"]
fn transfer_proofs_fold_as_a_tree() {
    let n = env("PQT_TRANSFERS", 42);
    let arity = env("PQT_ARITY", 2).max(2);
    let leaf_lb = env("PQT_OUTER_LOG_BLOWUP", 3);
    let fold_lb = env("PQT_FOLD_LOG_BLOWUP", 3);
    let par = env("PQT_PARALLEL", 1).max(1);
    let total = std::time::Instant::now();

    // leaves: groups of transfer proofs; a prover is prepared, from the first group of each size, and kept
    let start = std::time::Instant::now();
    let mut kinds: Vec<Kind> = Vec::new();
    let mut leaf_kinds: std::collections::HashMap<usize, (Prepared, usize)> = std::collections::HashMap::new();
    let mut groups = Vec::new();
    let (mut seed, mut left) = (5000u64, n);
    while left > 0 {
        let g = left.min(arity);
        groups.push((g, seed));
        seed += g as u64;
        left -= g;
    }
    for &(g, seed) in &groups {
        if !leaf_kinds.contains_key(&g) {
            let blk = block(g, seed);
            let p = prepare(&blk.circuit, &blk.schema, leaf_lb);
            kinds.push(Kind { verifier: p.verifier(), log_blowup: leaf_lb });
            leaf_kinds.insert(g, (p, kinds.len() - 1));
        }
    }
    let prepared_leaves = start.elapsed();
    let leaf_kinds = &leaf_kinds;
    let mut level: Vec<Node> = in_parallel(groups, par, |(g, seed)| {
        let blk = block(g, seed);
        let traces = blk.run(&blk.private).expect("the transfer proofs verify in the circuit");
        let (p, kind) = &leaf_kinds[&g];
        let proof = p.prove(&traces).unwrap();
        p.verifier().verify(&proof, &blk.statement).unwrap();
        Node { kind: *kind, statement: blk.statement, proof }
    });
    println!(
        "leaves: {n} transfer proofs in {} leaf proofs of up to {arity}, {:?} ({prepared_leaves:?} preparing), leaf proof {} bytes",
        level.len(),
        start.elapsed(),
        size(&level[0].proof)
    );

    // folds, level by level; a circuit built, prepared and kept for each shape (the kinds of its children)
    let mut circuits: std::collections::HashMap<Vec<usize>, (FoldCircuit, usize)> = std::collections::HashMap::new();
    let mut depth = 0;
    while level.len() > 1 {
        depth += 1;
        let start = std::time::Instant::now();
        let mut groups: Vec<Vec<Node>> = Vec::new();
        let mut it = level.into_iter().peekable();
        while it.peek().is_some() {
            groups.push(it.by_ref().take(arity).collect());
        }
        let mut build = std::time::Duration::ZERO;
        for group in groups.iter().filter(|g| g.len() > 1) {
            let shape: Vec<usize> = group.iter().map(|c| c.kind).collect();
            if !circuits.contains_key(&shape) {
                let children: Vec<&Node> = group.iter().collect();
                let fc = fold_circuit(&kinds, &children, fold_lb);
                build += fc.built + fc.prepared_in;
                kinds.push(Kind { verifier: fc.prepared.verifier(), log_blowup: fold_lb });
                circuits.insert(shape, (fc, kinds.len() - 1));
            }
        }
        let folds = groups.iter().filter(|g| g.len() > 1).count();
        let (kinds_ref, circuits_ref) = (&kinds, &circuits);
        let results: Vec<(Node, (usize, usize))> = in_parallel(groups, par, |mut group| {
            if group.len() == 1 {
                return (group.pop().unwrap(), (0, 0));
            }
            let children: Vec<&Node> = group.iter().collect();
            let shape: Vec<usize> = children.iter().map(|c| c.kind).collect();
            let (fc, kind) = &circuits_ref[&shape];
            let statement = fold_statement(kinds_ref, &children);
            let (public, private, _) = fold_inputs(kinds_ref, fc, &children);
            let traces = run_circuit(&fc.circuit, &public, &private).expect("the children verify in the fold circuit");
            let cost = (compressions(&traces), traces.alu_trace.values.len());
            let proof = fc.prepared.prove(&traces).unwrap();
            fc.prepared.verifier().verify(&proof, &statement).unwrap();
            (Node { kind: *kind, statement, proof }, cost)
        });
        let most = results.iter().map(|r| r.1).max().unwrap_or((0, 0));
        level = results.into_iter().map(|r| r.0).collect();
        println!(
            "level {depth}: {folds} folds to {} proofs in {:?} (new circuits built and prepared {build:?}); \
             largest fold {} BLAKE2s compressions, alu {} ops, proof {} bytes",
            level.len(),
            start.elapsed(),
            most.0,
            most.1,
            level.iter().map(|l| size(&l.proof)).max().unwrap_or(0)
        );
    }
    let root = &level[0];
    let mut wrong = root.statement.clone();
    wrong[0] += F::ONE;
    assert!(kinds[root.kind].verifier.verify(&root.proof, &wrong).is_err(), "a changed statement verified");
    println!(
        "tree of {n} transfer proofs, arity {arity}, leaf blowup 2^{leaf_lb}, fold blowup 2^{fold_lb}, {par} at a time: \
         {depth} fold levels, {} circuit shapes; root proof {} bytes; {:?} in all",
        circuits.len() + leaf_kinds.len(),
        size(&root.proof),
        total.elapsed()
    );
}
