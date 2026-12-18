//! One proof for a block's PQ transfers. Each dedicated transfer STARK is checked inside a recursive verifier circuit
//! that hashes the transfer's statement into a chain: h_next = sponge(h_prev, length, statement), with the same
//! Poseidon2 duplex sponge as the STARKs' transcripts. Its statement is [h_prev, h_next, 1]. Neighbouring links are
//! folded up a binary tree (the fold checks left h_next = right h_prev and adds the counts), and a last layer re-proves
//! the root with a larger blowup. The block proof's statement is [h_0, h_n, n] whatever the block size; a checker
//! recomputes the chain from the transfers' statements in block order.


use p3_circuit_prover::{BatchStarkProof, CircuitVerifier};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use p3_recursion::builtin_config::*;
use p3_challenger::{CanObserve, CanSample, DuplexChallenger};
use p3_circuit::{CircuitBuilder, StateTransitionLayout};
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::Poseidon2KoalaBear;
use p3_recursion::{
    CircuitChallenger, RecursiveChallenger, Target,
    BatchOnly, FriRecursionBackend, Poseidon2Config, ProveNextLayerParams,
    TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedLayer, TrustedPreparedSource, VerifierLimits,
};
use p3_uni_stark::{Proof, StarkGenericConfig};
use pq_p3_transfer::{prover, public_values, Transfer, TransferAir, F};
use rand::rngs::StdRng;
use rand::SeedableRng;

/// Degree of the extension field the challenges come from: 4 by default, 8 with the `d8` feature (128 bits
/// proven on every layer, bench/soundness.py).
#[cfg(not(feature = "d8"))]
pub const EXT: usize = 4;
#[cfg(feature = "d8")]
pub const EXT: usize = 8;

/// The dedicated transfer prover's configuration, as the recursion library names it.
#[cfg(not(feature = "d8"))]
pub type Inner = KoalaBearD4Poseidon2SaltedConfig<StdRng>;
#[cfg(feature = "d8")]
pub type Inner = KoalaBearD8Poseidon2W24SaltedConfig<StdRng>;
/// Every layer above the transfers.
#[cfg(not(feature = "d8"))]
pub type Outer = KoalaBearD4Poseidon2BinaryConfig;
#[cfg(feature = "d8")]
pub type Outer = KoalaBearD8Poseidon2W24BinaryConfig;
type Commit = <<Inner as StarkGenericConfig>::Pcs as p3_commit::Pcs<
    <Inner as StarkGenericConfig>::Challenge,
    <Inner as StarkGenericConfig>::Challenger,
>>::Commitment;

pub fn inner_config() -> Inner {
    // the same FRI as pq_p3_transfer::prover: blowup 16, final polynomial 16, folding by 4, its query count, 16 bits
    // of grinding, as many random codewords as the extension degree, salts of 4
    let q = prover::QUERIES as u32;
    let r = || StdRng::seed_from_u64(0);
    #[cfg(not(feature = "d8"))]
    let c = {
        let d = FriConfigV1::new(SuiteIdV1::KoalaBearD4Poseidon2SaltedFri, 4, 4, 2, q, 0, 16, 0, 0, 4, 4);
        koala_bear_d4_poseidon2_salted(&d, &VerifierLimits::default(), r(), r(), r())
    };
    #[cfg(feature = "d8")]
    let c = {
        let d = FriConfigV1::new(SuiteIdV1::KoalaBearD8Poseidon2W24SaltedFri, prover::LOG_BLOWUP as u32, 4, 2, q, 0, 16, 0, 0, 8, 4);
        koala_bear_d8_poseidon2_w24_salted(&d, &VerifierLimits::default(), r(), r(), r())
    };
    c.expect("inner descriptor")
}

/// log blowup and queries, with 16 bits of grinding. At degree 4 each setting is 128 bits by the usual query count,
/// less when strictly proven (bench/soundness.py: 74 bits for a folding layer, 67 for the root). At degree 8 they
/// are proven: 128.7 bits for a folding layer, 131 for the root. The query term sets both; the commit term is
/// near 2^-160 at the 2^16 to 2^17 rows these layers have, so the rows do not change them.
pub fn outer_config(log_blowup: u32, queries: u32) -> Outer {
    outer_config_with(log_blowup, queries, 16, 0)
}

/// The folding layers' config. For benchmarks, FOLD_LOG_BLOWUP, FOLD_QUERIES, FOLD_POW and FOLD_CAP (Merkle cap
/// height) override it; the caller must keep it at 128 proven bits (bench/soundness.py).
fn fold_config() -> Outer {
    static P: std::sync::OnceLock<(u32, u32, u32, u32)> = std::sync::OnceLock::new();
    let &(b, q, w, c) = P.get_or_init(|| {
        let v = |k: &str, d: u32| std::env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d);
        (v("FOLD_LOG_BLOWUP", FOLD.0), v("FOLD_QUERIES", FOLD.1), v("FOLD_POW", 16), v("FOLD_CAP", 0))
    });
    outer_config_with(b, q, w, c)
}

fn outer_config_with(log_blowup: u32, queries: u32, pow: u32, cap: u32) -> Outer {
    #[cfg(not(feature = "d8"))]
    let c = {
        let d = FriConfigV1::new(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, log_blowup, 0, 3, queries, 0, pow, cap, cap, 0, 0);
        koala_bear_d4_poseidon2_binary(&d, &VerifierLimits::default())
    };
    #[cfg(feature = "d8")]
    let c = {
        let d = FriConfigV1::new(SuiteIdV1::KoalaBearD8Poseidon2W24BinaryFri, log_blowup, 0, 3, queries, 0, pow, cap, cap, 0, 0);
        koala_bear_d8_poseidon2_w24_binary(&d, &VerifierLimits::default())
    };
    c.expect("outer descriptor")
}

/// Folding layers: blowup 4, 112 queries (fast). The root layer: blowup 16, 56 queries (small). At degree 8 the
/// folding layers take blowup 8 and 76 queries (129.1 bits proven): their circuits verify fewer queries, so their
/// tables are half as tall (2^17 rows) for the same commitment size, and one fold proves in 1.2 s, not 1.6 s
/// (bench/results/fold-fri-sweep.txt). The root takes two more queries.
#[cfg(not(feature = "d8"))]
pub const FOLD: (u32, u32) = (2, 112);
#[cfg(not(feature = "d8"))]
pub const ROOT: (u32, u32) = (4, 56);
#[cfg(feature = "d8")]
pub const FOLD: (u32, u32) = (3, 76);
#[cfg(feature = "d8")]
pub const ROOT: (u32, u32) = (4, 58);

#[cfg(not(feature = "d8"))]
type Backend = p3_recursion::FriRecursionBackendForExt<4>;
#[cfg(not(feature = "d8"))]
fn backend() -> Backend {
    FriRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16).for_extension_degree::<4>()
}
/// Degree 8 hashes with the base-field width-24 Poseidon2 table, challenger included (as the library's degree 5
/// does with width 16).
#[cfg(feature = "d8")]
type Backend = p3_recursion::FriRecursionBackendD8<WIDTH, RATE>;
#[cfg(feature = "d8")]
fn backend() -> Backend {
    FriRecursionBackend::<WIDTH, RATE>::new_d8(Poseidon2Config::KOALA_BEAR_D1_W24)
}

type Challenge = BinomialExtensionField<F, EXT>;

#[cfg(not(feature = "d8"))]
fn circuit_challenger() -> CircuitChallenger<WIDTH, RATE, Poseidon2Config> {
    CircuitChallenger::new_koalabear()
}
#[cfg(feature = "d8")]
fn circuit_challenger() -> CircuitChallenger<WIDTH, RATE, Poseidon2Config> {
    CircuitChallenger::new(Poseidon2Config::KOALA_BEAR_D1_W24)
}

/// The Poseidon2 sponge of the transcripts and the chain: width and rate, as in pq_p3_transfer::prover (16 and 8,
/// or 24 and 12 at degree 8).
pub const WIDTH: usize = prover::WIDTH;
pub const RATE: usize = prover::RATE;

/// Width of a chain value: one rate of the sponge. 8 field elements (about 248 bits), or 12 at degree 8 (about 372
/// bits, 186 against collisions).
pub const CHAIN: usize = RATE;
/// Chain state, chain state, count; counts up to 2^16 - 1 transfers.
pub fn chain_layout() -> StateTransitionLayout {
    StateTransitionLayout::base(CHAIN, 16).expect("chain layout")
}

#[cfg(not(feature = "d8"))]
fn perm() -> Poseidon2KoalaBear<WIDTH> {
    p3_koala_bear::default_koalabear_poseidon2_16()
}
#[cfg(feature = "d8")]
fn perm() -> Poseidon2KoalaBear<WIDTH> {
    p3_koala_bear::default_koalabear_poseidon2_24()
}

/// The next chain value after a transfer with this statement.
pub fn link(prev: &[F; CHAIN], statement: &[F]) -> [F; CHAIN] {
    let mut c = DuplexChallenger::<F, Poseidon2KoalaBear<WIDTH>, WIDTH, RATE>::new(perm());
    c.observe_slice(prev);
    c.observe(F::from_usize(statement.len()));
    c.observe_slice(statement);
    core::array::from_fn(|_| c.sample())
}

/// The same, in a circuit: h_prev is a private input, the statement is the verified child statement.
fn link_in_circuit(b: &mut CircuitBuilder<Challenge>, statement: &[Target]) -> Vec<Target> {
    let prev = b.alloc_private_inputs(CHAIN, "chain value before this transfer");
    // At degree 8 the challenger hashes in the base field, so nothing else passes h_prev through the ALU, and the
    // statement would export a private input no operation produces. (h_prev + 1) - 1 claims each one in an ALU row
    // and exports the ALU result, the same value. (The builder folds x * 1 and x + 0 away, not this.)
    #[cfg(feature = "d8")]
    let prev: Vec<Target> = {
        let one = b.define_const(Challenge::ONE);
        prev.iter().map(|&p| {
            let q = b.add(p, one);
            b.sub(q, one)
        }).collect()
    };
    let mut c = circuit_challenger();
    RecursiveChallenger::<F, Challenge>::observe_slice(&mut c, b, &prev);
    let len = b.define_const(Challenge::from(F::from_usize(statement.len())));
    RecursiveChallenger::<F, Challenge>::observe(&mut c, b, len);
    RecursiveChallenger::<F, Challenge>::observe_slice(&mut c, b, statement);
    let next: Vec<Target> = (0..CHAIN).map(|_| RecursiveChallenger::<F, Challenge>::sample(&mut c, b)).collect();
    let one = b.define_const(Challenge::ONE);
    [prev, next, vec![one]].concat()
}

/// A bundle's link, in a circuit: like a transfer's, but the count is the bundle's number of transfers.
fn bundle_link_in_circuit(b: &mut CircuitBuilder<Challenge>, statement: &[Target]) -> Vec<Target> {
    let mut out = link_in_circuit(b, statement);
    out[2 * CHAIN] = statement[2 * CHAIN];
    out
}

/// The statement of a block made of mempool bundles, in order: the chain runs over the bundles' statements
/// ([0, h, n] each), the count is all their transfers.
pub fn bundles_statement<'a>(bundles: impl IntoIterator<Item = &'a [F]>) -> Vec<F> {
    let start = [F::ZERO; CHAIN];
    let (mut h, mut n) = (start, F::ZERO);
    for s in bundles {
        h = link(&h, s);
        n += s[2 * CHAIN];
    }
    [&start[..], &h[..], &[n]].concat()
}

/// The statement a block proof is checked against: [h_0, h_n, n] for these transfer statements, h_0 = 0.
pub fn block_statement<'a>(statements: impl IntoIterator<Item = &'a [F]>) -> Vec<F> {
    block_statement_from([F::ZERO; CHAIN], statements)
}

/// The statement of a block whose chain starts where the previous block's ended (`start`), so that block proofs in
/// a row fold into one proof for the whole range: [start, end, number of transfers].
pub fn block_statement_from<'a>(start: [F; CHAIN], statements: impl IntoIterator<Item = &'a [F]>) -> Vec<F> {
    let (mut h, mut n) = (start, 0u64);
    for s in statements {
        h = link(&h, s);
        n += 1;
    }
    [&start[..], &h[..], &[F::from_u64(n)]].concat()
}

/// A dedicated transfer proof ready to be checked in a circuit.
pub struct Leaf {
    pub air: TransferAir,
    pub proof: Proof<Inner>,
    pub statement: Vec<F>,
    commit: Commit,
    /// Leaves of one kind (same shape, so the same preprocessed commitment) share a circuit.
    kind: u64,
    shape: pq_p3_transfer::Shape,
}

impl Leaf {
    /// From a proof made by pq_p3_transfer::prover (checked here first).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let public = prover::verify(bytes)?;
        let n = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
        let (proof, _): (Proof<prover::Config>, usize) =
            bincode::serde::decode_from_slice(&bytes[9 + n..], bincode::config::standard()).map_err(|e| e.to_string())?;
        let proof: Proof<Inner> = recode(&proof)?;
        let shape = pq_p3_transfer::Shape { inputs: public.key_images.len(), outputs: public.outputs.len() };
        let key = prover::compute_key(shape).map_err(err)?;
        let commit: Commit = recode(&key.commitment)?;
        let kind = kind_of(&[0, shape.inputs as u64, shape.outputs as u64]);
        Ok(Leaf {
            air: TransferAir::new(shape, None),
            proof,
            statement: public_values(&public).ok_or("statement")?,
            commit,
            kind,
            shape,
        })
    }

    pub fn prove(t: &Transfer) -> Result<Self, String> {
        Self::from_bytes(&prover::prove(t)?)
    }

    fn source(&self) -> TrustedPreparedSource<'_, '_, Inner, TransferAir> {
        TrustedPreparedSource::UniStark {
            config: inner_config(),
            air: &self.air,
            preprocessed_commit: Some(self.commit.clone()),
            proof: &self.proof,
            public_inputs: &self.statement,
        }
    }

    fn input(&self) -> TrustedPreparedInput<'_, Inner> {
        TrustedPreparedInput::UniStark { proof: &self.proof, public_inputs: &self.statement }
    }
}

/// Same values, the recursion library's type names.
fn recode<A: serde::Serialize, B: serde::de::DeserializeOwned>(a: &A) -> Result<B, String> {
    postcard::from_bytes(&postcard::to_allocvec(a).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// A proof of some of the block's transfers, and the verifier for its circuit.
pub struct Node {
    pub proof: BatchStarkProof<Outer>,
    pub verifier: CircuitVerifier<Outer>,
    pub statement: Vec<F>,
    /// Which circuit made the proof: nodes of the same kind have the same verifier, so one prepared circuit
    /// folds every pair of the same two kinds.
    pub kind: u64,
}

/// The kind of a proved node: its verifier, so nodes of the same shape share their parent's circuit wherever they
/// sit in the tree (from the third level up a fold's tables stop changing).
#[tracing::instrument(skip_all, name = "verifier kind")]
fn verifier_kind(tag: u64, verifier: &CircuitVerifier<Outer>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    tag.hash(&mut h);
    verifier.encode_verifier_artifact(limits()).expect("verifier artifact").hash(&mut h);
    h.finish()
}

fn kind_of(parts: &[u64]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

impl Node {
    fn source(&self) -> TrustedPreparedSource<'static, '_, Outer, BatchOnly> {
        TrustedPreparedSource::BatchStark { verifier: self.verifier.clone(), proof: &self.proof, statement: &self.statement }
    }
    fn input(&self) -> TrustedPreparedInput<'_, Outer> {
        TrustedPreparedInput::BatchStark { proof: &self.proof, statement: &self.statement }
    }
}

type E = String;
fn err(e: impl std::fmt::Debug) -> E {
    format!("{e:?}")
}

type LeafOwner<'a> = TrustedPreparedLayer<'a, Inner, Outer, TransferAir, Backend, EXT>;

/// Prepared circuits kept for the life of the process: they depend only on the kinds of their children (and the
/// fixed configuration), so a node builds each once, not once a block.
struct Owners {
    airs: HashMap<u64, &'static TransferAir>,
    leaves: HashMap<u64, Arc<LeafOwner<'static>>>,
    folds: HashMap<(u64, u64), Arc<FoldOwner>>,
    shrinks: HashMap<u64, Arc<ShrinkOwner>>,
}

fn owners() -> std::sync::MutexGuard<'static, Owners> {
    static O: std::sync::OnceLock<Mutex<Owners>> = std::sync::OnceLock::new();
    O.get_or_init(|| Mutex::new(Owners { airs: HashMap::new(), leaves: HashMap::new(), folds: HashMap::new(), shrinks: HashMap::new() }))
        .lock()
        .unwrap()
}

/// How many prepared circuits this process has built (chain, fold): for benchmarks.
pub fn circuits_built() -> (usize, usize) {
    let o = owners();
    (o.leaves.len(), o.folds.len())
}

fn static_air(a: &Leaf) -> &'static TransferAir {
    *owners().airs.entry(a.kind).or_insert_with(|| Box::leak(Box::new(TransferAir::new(a.shape, None))))
}

fn leaf_owner(a: &Leaf) -> Result<LeafOwner<'static>, E> {
    TrustedPreparedLayer::new_derived(
        TrustedPreparedSource::UniStark {
            config: inner_config(),
            air: static_air(a),
            preprocessed_commit: Some(a.commit.clone()),
            proof: &a.proof,
            public_inputs: &a.statement,
        },
        fold_config(),
        backend(),
        ProveNextLayerParams::default(),
        chain_layout().statement_schema(),
        link_in_circuit,
    )
    .map_err(err)
}

fn chain_leaf(a: &Leaf, prev: &[F; CHAIN]) -> Result<Node, E> {
    let cached = owners().leaves.get(&a.kind).cloned();
    let owner = match cached {
        Some(o) => o,
        None => {
            let o = Arc::new(leaf_owner(a)?);
            owners().leaves.entry(a.kind).or_insert(o).clone()
        }
    };
    chain_leaf_with(&owner, a, prev)
}

/// One proof, on the GPU when there is room for all of it there and on the CPU otherwise (pq-p3-gpu, with
/// LDEs kept on the card); the proof is the same either way.
fn on_device<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(feature = "gpu")]
    {
        pq_p3_gpu::proof_scope(f)
    }
    #[cfg(not(feature = "gpu"))]
    {
        f()
    }
}

#[tracing::instrument(skip_all, name = "chain leaf")]
fn chain_leaf_with(owner: &LeafOwner<'_>, a: &Leaf, prev: &[F; CHAIN]) -> Result<Node, E> {
    let private: Vec<Challenge> = prev.iter().map(|&v| Challenge::from(v)).collect();
    let out = on_device(|| owner.prove_with_private(a.input(), &private)).map_err(err)?;
    let next = link(prev, &a.statement);
    let verifier = owner.verifier();
    let kind = verifier_kind(1, &verifier);
    Ok(Node { proof: out.0, verifier, statement: [&prev[..], &next[..], &[F::ONE]].concat(), kind })
}

/// Each leaf checked and chained to the one before; one prepared circuit per kind of leaf.
fn chain_leaves(leaves: &[Leaf], prevs: &[[F; CHAIN]], serial: bool) -> Result<Vec<Node>, E> {
    use rayon::prelude::*;
    let mut kinds: Vec<u64> = leaves.iter().map(|l| l.kind).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let missing: Vec<&Leaf> = {
        let o = owners();
        kinds.iter().filter(|k| !o.leaves.contains_key(*k)).map(|k| leaves.iter().find(|l| l.kind == *k).unwrap()).collect()
    };
    let built: Vec<(u64, LeafOwner<'static>)> = if serial {
        missing.iter().map(|l| Ok((l.kind, leaf_owner(l)?))).collect::<Result<_, E>>()?
    } else {
        missing.par_iter().map(|l| Ok((l.kind, leaf_owner(l)?))).collect::<Result<_, E>>()?
    };
    let table: Vec<Arc<LeafOwner<'static>>> = {
        let mut o = owners();
        for (k, w) in built {
            o.leaves.entry(k).or_insert_with(|| Arc::new(w));
        }
        kinds.iter().map(|k| o.leaves[k].clone()).collect()
    };
    let one = |(l, p): (&Leaf, &[F; CHAIN])| chain_leaf_with(&table[kinds.binary_search(&l.kind).unwrap()], l, p);
    if serial {
        leaves.iter().zip(prevs).map(one).collect()
    } else {
        leaves.par_iter().zip(prevs.par_iter()).map(one).collect()
    }
}

/// A mempool bundle (a block-style proof of some transfers, its chain from zero) as one link of a block's chain.
fn bundle_link(bundle: &Node, prev: &[F; CHAIN]) -> Result<Node, E> {
    let owner = TrustedPreparedLayer::<_, _, BatchOnly, _, EXT>::new_derived(
        bundle.source(),
        fold_config(),
        backend(),
        ProveNextLayerParams::default(),
        chain_layout().statement_schema(),
        bundle_link_in_circuit,
    )
    .map_err(err)?;
    let private: Vec<Challenge> = prev.iter().map(|&v| Challenge::from(v)).collect();
    let out = on_device(|| owner.prove_with_private(bundle.input(), &private)).map_err(err)?;
    let next = link(prev, &bundle.statement);
    let verifier = owner.verifier();
    let kind = verifier_kind(1, &verifier);
    Ok(Node { proof: out.0, verifier, statement: [&prev[..], &next[..], &[bundle.statement[2 * CHAIN]]].concat(), kind })
}

/// A block proof from mempool bundles, in order, instead of from each transfer proof: the miner links each bundle
/// (in parallel), folds the links and re-proves the root small. Checked against `bundles_statement`.
pub fn prove_block_from_bundles(bundles: &[Node], log: &mut dyn FnMut(String)) -> Result<Node, E> {
    use rayon::prelude::*;
    if bundles.is_empty() {
        return Err("no bundles".into());
    }
    let t = std::time::Instant::now();
    let mut prevs = Vec::with_capacity(bundles.len());
    let mut h = [F::ZERO; CHAIN];
    for b in bundles {
        if b.statement[..CHAIN] != [F::ZERO; CHAIN] {
            return Err("a bundle's chain must start at zero".into());
        }
        prevs.push(h);
        h = link(&h, &b.statement);
    }
    let mut level: Vec<Node> =
        bundles.par_iter().zip(prevs.par_iter()).map(|(b, p)| bundle_link(b, p)).collect::<Result<_, _>>()?;
    log(format!("{} bundles linked: {:.1?}", bundles.len(), t.elapsed()));
    while level.len() > 1 {
        let t = std::time::Instant::now();
        let odd = if level.len() % 2 == 1 { level.pop() } else { None };
        let mut next: Vec<Node> = fold_level(&level, false)?;
        next.extend(odd);
        level = next;
        log(format!("folded to {}: {:.1?}{}", level.len(), t.elapsed(), rows(&level)));
    }
    let t = std::time::Instant::now();
    let root = shrink(&level.pop().unwrap())?;
    log(format!("root re-proved small: {:.1?}{}", t.elapsed(), rows(core::slice::from_ref(&root))));
    Ok(root)
}

type FoldOwner =
    TrustedPreparedAggregation<'static, 'static, Outer, Outer, BatchOnly, BatchOnly, Backend, EXT>;

fn fold_owner(a: &Node, b: &Node) -> Result<FoldOwner, E> {
    TrustedPreparedAggregation::new_state_transition(
        a.source(),
        b.source(),
        fold_config(),
        backend(),
        ProveNextLayerParams::default(),
        chain_layout(),
    )
    .map_err(err)
}

fn fold_nodes(a: &Node, b: &Node) -> Result<Node, E> {
    let key = (a.kind, b.kind);
    let cached = owners().folds.get(&key).cloned();
    let owner = match cached {
        Some(o) => o,
        None => {
            let o = Arc::new(fold_owner(a, b)?);
            owners().folds.entry(key).or_insert(o).clone()
        }
    };
    fold_with(&owner, a, b)
}

#[tracing::instrument(skip_all, name = "fold")]
fn fold_with(owner: &FoldOwner, a: &Node, b: &Node) -> Result<Node, E> {
    let out = on_device(|| owner.prove(a.input(), b.input())).map_err(err)?;
    let n = a.statement[2 * CHAIN] + b.statement[2 * CHAIN];
    let statement = [&a.statement[..CHAIN], &b.statement[CHAIN..2 * CHAIN], &[n]].concat();
    let verifier = owner.verifier();
    let kind = verifier_kind(2, &verifier);
    Ok(Node { proof: out.0, verifier, statement, kind })
}

/// The pairs of a level folded; one prepared circuit per pair of kinds.
fn fold_level(level: &[Node], serial: bool) -> Result<Vec<Node>, E> {
    use rayon::prelude::*;
    let pairs: Vec<&[Node]> = level.chunks(2).collect();
    let mut keys: Vec<(u64, u64)> = pairs.iter().map(|c| (c[0].kind, c[1].kind)).collect();
    keys.sort_unstable();
    keys.dedup();
    let missing: Vec<&[Node]> = {
        let o = owners();
        keys.iter()
            .filter(|k| !o.folds.contains_key(*k))
            .map(|k| *pairs.iter().find(|c| (c[0].kind, c[1].kind) == *k).unwrap())
            .collect()
    };
    let built: Vec<((u64, u64), FoldOwner)> = if serial {
        missing.iter().map(|c| Ok(((c[0].kind, c[1].kind), fold_owner(&c[0], &c[1])?))).collect::<Result<_, E>>()?
    } else {
        missing.par_iter().map(|c| Ok(((c[0].kind, c[1].kind), fold_owner(&c[0], &c[1])?))).collect::<Result<_, E>>()?
    };
    let table: Vec<Arc<FoldOwner>> = {
        let mut o = owners();
        for (k, w) in built {
            o.folds.entry(k).or_insert_with(|| Arc::new(w));
        }
        keys.iter().map(|k| o.folds[k].clone()).collect()
    };
    let one = |c: &&[Node]| fold_with(&table[keys.binary_search(&(c[0].kind, c[1].kind)).unwrap()], &c[0], &c[1]);
    if serial {
        pairs.iter().map(one).collect()
    } else {
        pairs.par_iter().map(one).collect()
    }
}

type ShrinkOwner = TrustedPreparedLayer<'static, Outer, Outer, BatchOnly, Backend, EXT>;

/// The root re-proved small; its prepared circuit kept per kind of child, as the folds' are.
#[tracing::instrument(skip_all, name = "shrink")]
fn shrink(a: &Node) -> Result<Node, E> {
    let cached = owners().shrinks.get(&a.kind).cloned();
    let owner = match cached {
        Some(o) => o,
        None => {
            let o = Arc::new(
                ShrinkOwner::new(a.source(), outer_config(ROOT.0, ROOT.1), backend(), ProveNextLayerParams::default())
                    .map_err(err)?,
            );
            owners().shrinks.entry(a.kind).or_insert(o).clone()
        }
    };
    let out = on_device(|| owner.prove(a.input())).map_err(err)?;
    let verifier = owner.verifier();
    let kind = verifier_kind(3, &verifier);
    Ok(Node { proof: out.0, verifier, statement: a.statement.clone(), kind })
}

/// One proof for all the leaves, in order. The leaves, and then each level's pairs, are proved in parallel.
/// Skip the native re-check of each child proof inside a fold (the fold's circuit checks it anyway; a bad child
/// then fails as a bad fold proof instead of an early error).
pub fn skip_native_child_checks(skip: bool) {
    p3_recursion::prepared::set_skip_native_child_checks(skip);
}

/// `log` gets a line per layer.
pub fn prove_block(leaves: &[Leaf], log: &mut dyn FnMut(String)) -> Result<Node, E> {
    prove_block_from([F::ZERO; CHAIN], leaves, log)
}

/// The end of a proof's chain: where the next block's chain starts.
pub fn chain_end(statement: &[F]) -> [F; CHAIN] {
    statement[CHAIN..2 * CHAIN].try_into().unwrap()
}

/// A block proof whose chain starts at `start` (the previous block's end).
pub fn prove_block_from(start: [F; CHAIN], leaves: &[Leaf], log: &mut dyn FnMut(String)) -> Result<Node, E> {
    if leaves.is_empty() {
        return Err("no transfers".into());
    }
    let t = std::time::Instant::now();
    let mut prevs = Vec::with_capacity(leaves.len());
    let mut h = start;
    for l in leaves {
        prevs.push(h);
        h = link(&h, &l.statement);
    }
    // FOLD_SERIAL=1: one circuit at a time (each still proved on every thread), for comparison
    let serial = std::env::var("FOLD_SERIAL").is_ok();
    let mut level: Vec<Node> = chain_leaves(leaves, &prevs, serial)?;
    log(format!("{} transfer proofs checked and chained: {:.1?}{}", leaves.len(), t.elapsed(), rows(&level)));
    while level.len() > 1 {
        let t = std::time::Instant::now();
        let odd = if level.len() % 2 == 1 { level.pop() } else { None };
        let mut next: Vec<Node> = fold_level(&level, serial)?;
        next.extend(odd);
        level = next;
        log(format!("folded to {}: {:.1?}{}", level.len(), t.elapsed(), rows(&level)));
    }
    let t = std::time::Instant::now();
    let root = shrink(&level.pop().unwrap())?;
    log(format!("root re-proved small: {:.1?}{}", t.elapsed(), rows(core::slice::from_ref(&root))));
    Ok(root)
}

/// A block proof built while transfers arrive: each transfer is checked and chained when it comes, and equal-sized
/// neighbours are folded at once (like a Merkle mountain range), so little is left when the block is closed.
#[derive(Default)]
pub struct Accumulator {
    stack: Vec<(u32, Node)>,
    next_prev: Option<[F; CHAIN]>,
}

impl Accumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// For a block whose chain starts at the previous block's end.
    pub fn starting_at(start: [F; CHAIN]) -> Self {
        Self { stack: Vec::new(), next_prev: Some(start) }
    }

    pub fn push(&mut self, leaf: &Leaf) -> Result<(), E> {
        let prev = self.next_prev.unwrap_or([F::ZERO; CHAIN]);
        let mut node = (0u32, chain_leaf(leaf, &prev)?);
        self.next_prev = Some(link(&prev, &leaf.statement));
        while matches!(self.stack.last(), Some((h, _)) if *h == node.0) {
            let (h, left) = self.stack.pop().unwrap();
            node = (h + 1, fold_nodes(&left, &node.1)?);
        }
        self.stack.push(node);
        Ok(())
    }

    /// Fold what is left, right to left, and re-prove the root small.
    pub fn finish(mut self) -> Result<Node, E> {
        let mut acc = self.stack.pop().ok_or("no transfers")?.1;
        while let Some((_, left)) = self.stack.pop() {
            acc = fold_nodes(&left, &acc)?;
        }
        shrink(&acc)
    }
}

/// One proof for a row of block proofs, each chained from the one before (`prove_block_from`): it proves every
/// transfer of the range, so the block proofs can be dropped. Pairs are folded in parallel, then the root is
/// re-proved small. Blocks out of order, or not chained, cannot be folded.
pub fn prove_range(blocks: Vec<Node>, log: &mut dyn FnMut(String)) -> Result<Node, E> {
    if blocks.is_empty() {
        return Err("no blocks".into());
    }
    for w in blocks.windows(2) {
        if w[0].statement[CHAIN..2 * CHAIN] != w[1].statement[..CHAIN] {
            return Err("blocks not chained in this order".into());
        }
    }
    let mut level = blocks;
    while level.len() > 1 {
        let t = std::time::Instant::now();
        let odd = if level.len() % 2 == 1 { level.pop() } else { None };
        let mut next: Vec<Node> = fold_level(&level, false)?;
        next.extend(odd);
        level = next;
        log(format!("blocks folded to {}: {:.1?}{}", level.len(), t.elapsed(), rows(&level)));
    }
    let t = std::time::Instant::now();
    let root = shrink(&level.pop().unwrap())?;
    log(format!("range root re-proved small: {:.1?}{}", t.elapsed(), rows(core::slice::from_ref(&root))));
    Ok(root)
}

/// A range proof built while blocks arrive: each new block proof is folded in at once with equal-sized neighbours
/// (like a Merkle mountain range), so memory stays small and a day's range proof is ready soon after its last block.
#[derive(Default)]
pub struct RangeAccumulator {
    stack: Vec<(u32, Node)>,
    end: Option<[F; CHAIN]>,
}

impl RangeAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// For a range that continues after a block whose chain ended at `end`.
    pub fn starting_after(end: [F; CHAIN]) -> Self {
        Self { stack: Vec::new(), end: Some(end) }
    }

    /// Whether `block` may come next: its chain must start where the range so far ends.
    pub fn check_next(&self, block: &Node) -> Result<(), E> {
        match self.end {
            Some(e) if block.statement[..CHAIN] != e => Err("block does not continue the range".into()),
            _ => Ok(()),
        }
    }

    pub fn push(&mut self, block: Node) -> Result<(), E> {
        self.check_next(&block)?;
        self.end = Some(chain_end(&block.statement));
        let mut node = (0u32, block);
        while matches!(self.stack.last(), Some((h, _)) if *h == node.0) {
            let (h, left) = self.stack.pop().unwrap();
            node = (h + 1, fold_nodes(&left, &node.1)?);
        }
        self.stack.push(node);
        Ok(())
    }

    /// Fold what is left, right to left, and re-prove the root small.
    pub fn finish(mut self) -> Result<Node, E> {
        let mut acc = self.stack.pop().ok_or("no blocks")?.1;
        while let Some((_, left)) = self.stack.pop() {
            acc = fold_nodes(&left, &acc)?;
        }
        shrink(&acc)
    }
}

/// Folds two proofs without the native check that their chains join, so tests can show the circuit refuses.
#[doc(hidden)]
pub fn fold_unchecked(a: &Node, b: &Node) -> Result<Node, E> {
    fold_nodes(a, b)
}

/// log2 of the tallest table's rows in a proof: the soundness figures in the docs hold up to a height.
pub fn max_log_rows(n: &Node) -> usize {
    n.proof.proof.degree_bits.iter().copied().max().unwrap_or(0)
}

fn rows(level: &[Node]) -> String {
    format!(", tables up to 2^{} rows", level.iter().map(max_log_rows).max().unwrap_or(0))
}

pub fn proof_bytes(n: &Node) -> usize {
    postcard::to_allocvec(&n.proof).map(|v| v.len()).unwrap_or(0)
}

pub fn verify(n: &Node, statement: &[F]) -> Result<(), E> {
    n.verifier.verify(&n.proof, statement).map_err(err)
}


use p3_recursion::artifact::{ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport, PortableVerifier};

fn limits() -> ArtifactLimits {
    ArtifactLimits::default()
}

impl Node {
    /// The root circuit's verifier, portable. It depends only on the transfers' shapes, in order.
    pub fn verifier_bytes(&self) -> Result<Vec<u8>, E> {
        self.verifier.encode_verifier_artifact(limits()).map_err(err)
    }
    pub fn proof_bytes(&self) -> Result<Vec<u8>, E> {
        self.verifier.encode_proof_artifact(&self.proof, limits()).map_err(err)
    }
}

/// Little-endian 4-byte words, as the portable verifier takes a statement.
pub fn statement_bytes(s: &[F]) -> Vec<u8> {
    use p3_field::PrimeField32;
    s.iter().flat_map(|v| v.as_canonical_u32().to_le_bytes()).collect()
}

/// Check a block proof with nothing but the pinned verifier for its shapes and the expected statement.
pub fn check(pinned_verifier: &[u8], proof: &[u8], statement: &[F]) -> Result<(), E> {
    let v = PortableVerifier::decode(pinned_verifier, ExpectedVerifierArtifact::from_trusted_bytes(pinned_verifier), limits())
        .map_err(err)?;
    v.verify_encoded(proof, CanonicalStatement::new(&statement_bytes(statement), statement.len())).map_err(err)
}

/// A block proof file: "PQB1", u16 count, then for each transfer a u32 length and its statement
/// (TransferPublic::to_bytes), then the block proof (portable artifact).
pub const BLOCK_MAGIC: &[u8; 4] = b"PQB1";

pub fn is_block_proof(b: &[u8]) -> bool {
    b.starts_with(BLOCK_MAGIC)
}

pub fn block_file(publics: &[pq_relation::transfer::TransferPublic], proof: &[u8]) -> Vec<u8> {
    let mut out = BLOCK_MAGIC.to_vec();
    out.extend((publics.len() as u16).to_le_bytes());
    for p in publics {
        let b = p.to_bytes();
        out.extend((b.len() as u32).to_le_bytes());
        out.extend(b);
    }
    out.extend(proof);
    out
}

/// The transfers' statements and the proof bytes.
pub fn parse_block_file(b: &[u8]) -> Result<(Vec<pq_relation::transfer::TransferPublic>, &[u8]), E> {
    if !is_block_proof(b) || b.len() < 6 {
        return Err("not a block proof".into());
    }
    let n = u16::from_le_bytes([b[4], b[5]]) as usize;
    if n == 0 {
        return Err("no transfers".into());
    }
    let mut at = 6;
    let mut publics = Vec::with_capacity(n);
    for _ in 0..n {
        let len = b.get(at..at + 4).ok_or("short file")?;
        let len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        at += 4;
        let s = b.get(at..at + len).ok_or("short file")?;
        publics.push(pq_relation::transfer::TransferPublic::from_bytes(s).ok_or("bad statement")?);
        at += len;
    }
    Ok((publics, &b[at..]))
}

/// The pinned verifier for blocks of these shapes, in order: read from `dir`, or made from sample transfers of the
/// same shapes (minutes) and kept there. The verifier depends only on the shapes, so it never comes from the prover.
/// The most transfers one block proof may hold.
pub const MAX_BLOCK_TRANSFERS: usize = 256;
/// The largest block proof file a verifier reads: the proof (about 350 KB) and the statements.
pub const MAX_BLOCK_FILE: usize = 2 << 20;

fn pin_path(dir: &std::path::Path, n: usize) -> std::path::PathBuf {
    dir.join(format!("{n}.verifier"))
}

/// The verifier for a block proof of `n` transfers, from the pins folder. Every transfer is proved in one shape, so
/// a block's verifier depends only on its number of transfers. Pins are made ahead of time (`make_pin`), never while
/// checking a block: making one costs as much as proving a block.
pub fn pinned_verifier(dir: &std::path::Path, n: usize) -> Result<Vec<u8>, E> {
    if n == 0 || n > MAX_BLOCK_TRANSFERS {
        return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
    }
    std::fs::read(pin_path(dir, n)).map_err(|_| format!("no verifier for {n} transfers: make it with --make-pin {n}"))
}

/// Makes and stores the verifier for block proofs of `n` transfers, from sample transfers.
pub fn make_pin(dir: &std::path::Path, n: usize) -> Result<Vec<u8>, E> {
    if n == 0 || n > MAX_BLOCK_TRANSFERS {
        return Err(format!("a block proof holds 1 to {MAX_BLOCK_TRANSFERS} transfers"));
    }
    let leaves: Vec<Leaf> = (0..n)
        .map(|i| Leaf::prove(&pq_p3_transfer::sample::transfer(1, 2, 1000 + i as u64)))
        .collect::<Result<_, _>>()?;
    let v = prove_block(&leaves, &mut |_| {})?.verifier_bytes()?;
    std::fs::create_dir_all(dir).map_err(err)?;
    let path = pin_path(dir, n);
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, &v).map_err(err)?;
    std::fs::rename(&tmp, &path).map_err(err)?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two transfers checked, chained and folded, without the root layer (which needs the most memory): the fold
    /// is checked natively against its statement, and refused for a changed one.
    #[test]
    fn two_transfers_chained_and_folded() {
        let leaves: Vec<Leaf> =
            [(1, 2), (2, 1)].iter().enumerate().map(|(i, &(a, b))| Leaf::prove(&pq_p3_transfer::sample::transfer(a, b, 7 + i as u64)).unwrap()).collect();
        let start = [F::ZERO; CHAIN];
        let a = chain_leaf(&leaves[0], &start).unwrap();
        let b = chain_leaf(&leaves[1], &chain_end(&a.statement)).unwrap();
        let folded = fold_nodes(&a, &b).unwrap();
        let expected = block_statement(leaves.iter().map(|l| &l.statement[..]));
        assert_eq!(folded.statement, expected);
        assert_eq!(expected.len(), 2 * CHAIN + 1);
        verify(&folded, &expected).unwrap();
        let mut wrong = expected.clone();
        wrong[CHAIN] += F::ONE;
        assert!(verify(&folded, &wrong).is_err());
    }
}
