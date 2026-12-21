//! Transfer proofs verified in a BLAKE2s recursion circuit, and that circuit's run proved: a block proof.
//!
//! PQT_TRANSFERS=n verifies n transfer proofs in one circuit (default 1). PQT_PROVE_OUTER=1 also proves the run
//! (BLAKE2s, degree 8, 128 bits, not hiding: the circuit takes in only the transfer proofs, which are hiding);
//! PQT_OUTER_LOG_BLOWUP picks its blowup (default 3), PQT_ALU_LANES its ALU packing (default 14).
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
type OuterConfig = p3_uni_stark::StarkConfig<
    p3_fri::TwoAdicFriPcs<F, p3_dft::Radix2DitParallel<F>, OuterMmcs, ExtensionMmcs<F, EF, OuterMmcs>>,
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
        p3_fri::TwoAdicFriPcs::new(p3_dft::Radix2DitParallel::default(), outer_mmcs(), outer_fri(log_blowup)),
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
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new("table_rows=info")).try_init();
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
    }
}

#[test]
#[ignore = "needs tens of GB of memory"]
fn block_proofs_fold_into_a_day_proof() {
    use p3_recursion::pcs::fri::{FriProofTargets, RecByteMmcs};
    use p3_recursion::pcs::restore_fri_query_paths_with;
    use p3_recursion::verifier::trusted_batch_tables;
    use p3_recursion::{replay_trusted_batch_layer_transcript, verify_trusted_p3_batch_proof_circuit_with_challenger};
    type BlockVal = RecByteMmcs<F, FieldHash, Compress>;
    type BlockFri = FriProofTargets<F, EF, RecExtensionValMmcs<F, EF, 32, BlockVal>, InputProofTargets<F, EF, BlockVal>, Witness<F>>;

    let k = env("PQT_BLOCKS", 2);
    let n = env("PQT_TRANSFERS", 1);
    let block_lb = env("PQT_OUTER_LOG_BLOWUP", 3);
    let day_lb = env("PQT_DAY_LOG_BLOWUP", 3);

    // k block proofs: the same circuit shape, other transfers
    let start = std::time::Instant::now();
    let mut blocks = Vec::new();
    let mut prepared = None;
    for j in 0..k {
        let blk = block(n, 1000 * (j as u64 + 1));
        let traces = blk.run(&blk.private).expect("the transfer proofs verify in the circuit");
        let p = prepared.get_or_insert_with(|| prepare(&blk.circuit, &blk.schema, block_lb));
        let outer = p.prove(&traces).unwrap();
        p.verifier().verify(&outer, &blk.statement).unwrap();
        println!("block {j}: {n} transfers, outer proof {} bytes", size(&outer));
        blocks.push((blk.statement, outer));
    }
    let blocks_in = start.elapsed();
    let verifier = prepared.expect("at least one block").verifier();
    let block_fri = outer_fri(block_lb);

    // the day circuit: every block proof checked against its statement, the relation from the retained verifier
    let start = std::time::Instant::now();
    let params = FriVerifierParams::with_mmcs(
        block_fri.log_blowup,
        block_fri.log_final_poly_len,
        block_fri.max_log_arity,
        block_fri.commit_proof_of_work_bits,
        block_fri.query_proof_of_work_bits,
        block_fri.num_queries,
        // unused: the Merkle trees hash with BLAKE2s
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .with_byte_hash(ByteHash::Blake2s);
    let mut b = CircuitBuilder::<EF>::new();
    b.enable_blake2s_compress::<F>();
    b.enable_recompose::<F>(p3_circuit::ops::generate_recompose_trace::<F, EF>);
    let mut all_inputs = Vec::new();
    for (statement, outer) in &blocks {
        let challenger = Blake2sFieldChallenger::new::<F, EF>(&mut b).unwrap();
        let (inputs, op_ids) = verify_trusted_p3_batch_proof_circuit_with_challenger::<
            OuterConfig,
            ByteCapTargets<F>,
            InputProofTargets<F, EF, BlockVal>,
            BlockFri,
            LogUpGadget,
            _,
            8,
        >(&verifier, &mut b, outer, statement, &params, &LogUpGadget::new(), challenger)
        .unwrap();
        assert!(op_ids.is_empty());
        all_inputs.push(inputs);
    }
    // the day statement: a digest of each block proof's public values, then each one's preprocessed commitment
    let mut message: Vec<p3_circuit::ExprId> = Vec::new();
    let mut values: Vec<F> = Vec::new();
    let mut block_publics = Vec::new();
    for ((statement, _), inputs) in blocks.iter().zip(&all_inputs) {
        let public_values = trusted_batch_tables::<OuterConfig, 8>(&verifier, statement).unwrap().public_values;
        message.extend(inputs.air_public_targets.iter().flatten());
        values.extend(public_values.iter().flatten());
        let commitment = inputs.common_data.preprocessed_commitment().expect("the block circuit has preprocessed columns");
        message.extend(ObservableCommitment::to_observation_targets(commitment));
        values.extend(
            <p3_recursion::CommonDataTargets<OuterConfig, ByteCapTargets<F>> as Recursive<EF>>::get_values(
                verifier.common_data(),
            )
            .into_iter()
            .map(|v| <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&v)[0]),
        );
        block_publics.push(public_values);
    }
    let digest = b.byte_hash_field_elements::<F>(ByteHash::Blake2s, &message).unwrap();
    let exports: Vec<_> = digest.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = b.set_statement_exports::<F>(&exports).unwrap();
    let day_statement: Vec<F> = FieldHash::new(Blake2sHash)
        .hash_iter(values.iter().copied())
        .chunks(2)
        .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
        .collect();
    let circuit = b.build().unwrap();
    let built = start.elapsed();

    let tree = outer_mmcs();
    let mut public = Vec::new();
    let mut private = Vec::new();
    let mut advice = 0;
    for (j, (((statement, outer), inputs), public_values)) in blocks.iter().zip(&all_inputs).zip(&block_publics).enumerate() {
        let (pub_j, priv_j) = inputs.pack_values(public_values, &outer.proof, verifier.common_data());
        public.extend(pub_j);
        private.extend(priv_j);
        if j == 0 {
            advice = private.len();
        }
        let OpeningTranscript { mut challenger, commitments_with_opening_points } =
            replay_trusted_batch_layer_transcript::<OuterConfig, 8>(&verifier, outer, statement)
                .expect("the transcript replays");
        observe_opened_values::<OuterConfig>(&mut challenger, &commitments_with_opening_points, block_fri.batch_proof_of_work_bits);
        let claims: Vec<_> = commitments_with_opening_points.iter().cloned().map(Into::into).collect();
        let paths = restore_fri_query_paths_with(&block_fri, &tree, &tree, &outer.proof.opening_proof, &mut challenger, &claims)
            .expect("the paths restore");
        for q in &paths {
            for path in q.input.iter().chain(&q.commit_phase) {
                for sibling in path {
                    private.extend(bytes_to_limbs(sibling).into_iter().map(EF::from_u16));
                }
            }
        }
    }
    let run = |private: &[EF]| {
        let mut runner = circuit.runner();
        runner.set_public_inputs(&public).unwrap();
        runner.set_private_inputs(private).map_err(|e| format!("{e:?}"))?;
        runner.run().map_err(|e| format!("{e:?}"))
    };
    let start = std::time::Instant::now();
    let traces = run(&private).expect("the block proofs verify in the day circuit");
    let ran = start.elapsed();
    let compressions = traces.non_primitive_traces.get(&NpoTypeId::blake2s_compress()).map_or(0, |t| t.rows());
    println!(
        "day circuit, {k} blocks of {n} transfers (blocks made in {blocks_in:?}): built in {built:?}, ran in {ran:?}; \
         {compressions} BLAKE2s compressions; alu {} ops, witness {}",
        traces.alu_trace.values.len(),
        traces.witness_trace.index.len()
    );
    let exported = traces
        .non_primitive_trace::<p3_circuit::ops::StatementTrace<F>>(&NpoTypeId::statement())
        .expect("the day circuit exports a statement");
    assert_eq!(exported.values, day_statement, "the day circuit's statement is the host's digest");
    let mut bad = private.clone();
    bad[advice] += EF::ONE;
    assert!(run(&bad).is_err(), "a changed sibling verified");

    if std::env::var("PQT_PROVE_OUTER").is_ok() {
        let start = std::time::Instant::now();
        let day = prepare(&circuit, &schema, day_lb);
        let prepared_in = start.elapsed();
        let start = std::time::Instant::now();
        let proof = day.prove(&traces).unwrap();
        let proved_in = start.elapsed();
        let start = std::time::Instant::now();
        day.verifier().verify(&proof, &day_statement).unwrap();
        let checked_in = start.elapsed();
        let mut wrong = day_statement.clone();
        wrong[0] += F::ONE;
        assert!(day.verifier().verify(&proof, &wrong).is_err(), "a changed day statement verified");
        let inputs: usize = blocks.iter().map(|(_, o)| size(o)).sum();
        println!(
            "day proof (blake2s, {k} blocks of {n} transfers, blowup 2^{day_lb}): prepared in {prepared_in:?}, \
             proved in {proved_in:?}, checked in {checked_in:?}, {} bytes (block proofs {inputs} bytes in all)",
            size(&proof)
        );
    }
}
