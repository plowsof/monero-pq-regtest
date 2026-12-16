//! Milestone: two dedicated transfer proofs folded into one proof by Plonky3 recursion, then checked against both
//! transfers' statements.
use std::time::Instant;

use p3_recursion::builtin_config::*;
use p3_recursion::{
    FriRecursionBackend, Poseidon2Config, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput,
    TrustedPreparedSource, VerifierLimits,
};
use p3_uni_stark::Proof;
use pq_p3_transfer::{prover, public_values, sample, Transfer, TransferAir};
use rand::rngs::StdRng;
use rand::SeedableRng;

type Inner = KoalaBearD4Poseidon2SaltedConfig<StdRng>;

fn inner_config() -> Inner {
    // the same FRI as pq_p3_transfer::prover: blowup 16, final polynomial 16, folding by 4, 42 queries, 16 bits
    let d = FriConfigV1::new(SuiteIdV1::KoalaBearD4Poseidon2SaltedFri, 4, 4, 2, 42, 0, 16, 0, 0, 4, 4);
    let r = || StdRng::seed_from_u64(0);
    koala_bear_d4_poseidon2_salted(&d, &VerifierLimits::default(), r(), r(), r()).expect("inner descriptor")
}

fn outer_config() -> KoalaBearD4Poseidon2BinaryConfig {
    // blowup 4, 84 queries, 16 bits of grinding: 1 x 84 + 16 = 100 bits proven
    let env = |k: &str, v: u32| std::env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(v);
    let (lb, q, arity, fin, cap) = (env("LB", 2), env("Q", 84), env("AR", 3), env("FIN", 0), env("CAP", 0));
    let d = FriConfigV1::new(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, lb, fin, arity, q, 0, 16, cap, cap, 0, 0);
    koala_bear_d4_poseidon2_binary(&d, &VerifierLimits::default()).expect("outer descriptor")
}

struct Leaf {
    air: TransferAir,
    proof: Proof<Inner>,
    statement: Vec<pq_p3_transfer::F>,
    commit: <<Inner as p3_uni_stark::StarkGenericConfig>::Pcs as p3_commit::Pcs<
        <Inner as p3_uni_stark::StarkGenericConfig>::Challenge,
        <Inner as p3_uni_stark::StarkGenericConfig>::Challenger,
    >>::Commitment,
}

fn leaf(t: &Transfer) -> Leaf {
    let bytes = prover::prove(t).unwrap();
    let n = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let (proof, _): (Proof<prover::Config>, usize) =
        bincode::serde::decode_from_slice(&bytes[9 + n..], bincode::config::standard()).unwrap();
    let proof: Proof<Inner> = postcard::from_bytes(&postcard::to_allocvec(&proof).unwrap()).unwrap();
    let shape = t.shape().unwrap();
    let key = prover::compute_key(shape).unwrap();
    Leaf {
        air: TransferAir::new(shape, None),
        proof,
        statement: public_values(&t.public()).unwrap(),
        commit: postcard::from_bytes(&postcard::to_allocvec(&key.commitment).unwrap()).unwrap(),
    }
}

fn src(l: &Leaf) -> TrustedPreparedSource<'_, '_, Inner, TransferAir> {
    TrustedPreparedSource::UniStark {
        config: inner_config(),
        air: &l.air,
        preprocessed_commit: Some(l.commit.clone()),
        proof: &l.proof,
        public_inputs: &l.statement,
    }
}

fn main() {
    if cfg!(feature = "d8") {
        eprintln!("pair is written for degree 4; build without --features d8");
        std::process::exit(2);
    }
    let a = leaf(&sample::transfer(1, 2, 1));
    let b = leaf(&sample::transfer(2, 2, 2));
    let backend = FriRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16).for_extension_degree::<4>();
    let t0 = Instant::now();
    let owner = TrustedPreparedAggregation::<_, _, TransferAir, TransferAir, _, 4>::new(
        src(&a),
        src(&b),
        outer_config(),
        backend,
        ProveNextLayerParams::default(),
    )
    .expect("prepare the fold");
    let prep = t0.elapsed();
    let t0 = Instant::now();
    let out = owner
        .prove(
            TrustedPreparedInput::UniStark { proof: &a.proof, public_inputs: &a.statement },
            TrustedPreparedInput::UniStark { proof: &b.proof, public_inputs: &b.statement },
        )
        .expect("fold");
    let prove = t0.elapsed();
    let statement: Vec<_> = a.statement.iter().chain(&b.statement).copied().collect();
    let t0 = Instant::now();
    owner.verifier().verify(&out.0, &statement).expect("the folded proof");
    let check = t0.elapsed();
    let size = postcard::to_allocvec(&out.0).unwrap().len();
    println!("2 transfer proofs folded: {size} bytes; prepare {prep:.1?}, fold {prove:.1?}, check {check:.1?}");
    let mut wrong = statement.clone();
    wrong[PV_KI0] += pq_p3_transfer::F::from_u32(1);
    assert!(owner.verifier().verify(&out.0, &wrong).is_err(), "another statement accepted");
    println!("the folded proof is refused for a changed statement");
}

const PV_KI0: usize = 28;
use p3_field::PrimeCharacteristicRing;
