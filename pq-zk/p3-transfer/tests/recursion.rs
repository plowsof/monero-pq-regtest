//! Transfer proofs verified in a BLAKE2s recursion circuit, and that circuit's run proved: a block proof.
//!
//! PQT_TRANSFERS=n verifies n transfer proofs in one circuit (default 1). PQT_PROVE_OUTER=1 also proves the run
//! (BLAKE2s, degree 8, 128 bits, not hiding: the circuit takes in only the transfer proofs, which are hiding);
//! PQT_OUTER_LOG_BLOWUP picks its blowup (default 3), PQT_ALU_LANES its ALU packing (default 14).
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

/// The outer proof's settings: the transfer proofs' hash, field and security, not hiding.
fn outer_config() -> OuterConfig {
    let log_blowup = env("PQT_OUTER_LOG_BLOWUP", 3);
    let mmcs = OuterMmcs::new(FieldHash::new(Blake2sHash), Compress::new(Blake2sHash), 0);
    let fri = FriParameters {
        log_blowup,
        log_final_poly_len: 4,
        max_log_arity: 2,
        // ceil(2 (131 - grinding) / log2(blowup)), as the transfer proofs
        num_queries: (2 * (131 - prover::POW_BITS)).div_ceil(log_blowup),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: prover::POW_BITS,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    p3_uni_stark::StarkConfig::new(
        p3_fri::TwoAdicFriPcs::new(p3_dft::Radix2DitParallel::default(), mmcs, fri),
        pq_blake2s_hash::challenger::Blake2sChallenger::new(Vec::new()),
    )
}

#[test]
#[ignore = "needs tens of GB of memory"]
fn transfer_proofs_verify_in_a_recursion_circuit() {
    let n = env("PQT_TRANSFERS", 1);
    let start = std::time::Instant::now();
    let proofs: Vec<Vec<u8>> =
        (0..n).map(|i| prover::prove(&sample::transfer(1, 2, 100 + i as u64)).expect("a transfer proves")).collect();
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

    let run = |private: &[EF]| {
        let mut runner = circuit.runner();
        runner.set_public_inputs(&public).unwrap();
        runner.set_private_inputs(private).map_err(|e| format!("{e:?}"))?;
        runner.run().map_err(|e| format!("{e:?}"))
    };
    let start = std::time::Instant::now();
    let traces = run(&private).expect("the transfer proofs verify in the circuit");
    let ran = start.elapsed();
    let compressions = traces.non_primitive_traces.get(&NpoTypeId::blake2s_compress()).map_or(0, |t| t.rows());
    println!(
        "{n} transfer proof(s) of {} bytes (proved in {proved:?}): circuit built in {built:?}, ran in {ran:?}; \
         {siblings} sibling digests, {compressions} BLAKE2s compressions; alu {} ops, witness {}",
        proofs[0].len(),
        traces.alu_trace.values.len(),
        traces.witness_trace.index.len()
    );
    let exported = traces
        .non_primitive_trace::<p3_circuit::ops::StatementTrace<F>>(&NpoTypeId::statement())
        .expect("the circuit exports a statement");
    assert_eq!(exported.values, statement, "the circuit's statement is the host's digest");
    let mut bad = private.clone();
    bad[advice] += EF::ONE;
    assert!(run(&bad).is_err(), "a changed sibling verified");

    if std::env::var("PQT_PROVE_OUTER").is_ok() {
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
        let mut prover = BatchStarkProver::new(outer_config()).with_table_packing(packing);
        prover.register_table_prover(Box::new(Blake2sCompressProver::<8>));
        prover.register_recompose_table::<8>(true);
        prover.register_table_prover(Box::new(StatementProver::<8>::new(schema.clone())));
        let start = std::time::Instant::now();
        let prepared =
            prover.prepare_circuit::<EF, 8>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard).unwrap();
        let prepared_in = start.elapsed();
        let start = std::time::Instant::now();
        let outer = prepared.prove(&traces).unwrap();
        let proved_in = start.elapsed();
        let start = std::time::Instant::now();
        prepared.verifier().verify(&outer, &statement).unwrap();
        let checked_in = start.elapsed();
        let mut wrong = statement.clone();
        wrong[0] += F::ONE;
        assert!(prepared.verifier().verify(&outer, &wrong).is_err(), "a changed statement verified");
        let size = bincode::serde::encode_to_vec(&outer, bincode::config::standard()).map(|v| v.len()).unwrap_or(0);
        println!(
            "outer proof (blake2s, {n} transfers): prepared in {prepared_in:?}, proved in {proved_in:?}, checked in {checked_in:?}, \
             {size} bytes; statement {} values",
            statement.len()
        );
    }
}
