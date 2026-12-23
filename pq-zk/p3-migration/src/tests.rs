use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_batch_stark::{prove_batch, verify_batch, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use rand::RngExt;

use crate::bytes::{self, ByteCounts, ByteTable, XorCounts, XorTable};
use crate::leaf::{self, LeafHash};
use crate::merkle::{self, Merkle};
use crate::config::{config_with, F};
use crate::field25519::{self, LIMBS, MUL_COLS};
use crate::smul::{self, Job, ScalarMul};
use crate::ed;
use crate::blake;
use crate::keccak::{self, Hasher, KeccakPerm};
use num_bigint::BigUint;

/// A test table: one multiplication a b mod p a row, a and b sent to the byte table too.
#[derive(Clone, Copy)]
struct MulTest;

const W: usize = 2 * LIMBS + MUL_COLS;

impl<F: Field> BaseAir<F> for MulTest {
    fn width(&self) -> usize {
        W
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for MulTest {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let a: Vec<AB::Expr> = row[..LIMBS].iter().map(|&v| v.into()).collect();
        let b: Vec<AB::Expr> = row[LIMBS..2 * LIMBS].iter().map(|&v| v.into()).collect();
        let ab: Vec<AB::Expr> = a.iter().chain(&b).cloned().collect();
        bytes::send(builder, &ab);
        field25519::eval_mul(builder, &a, &b, &row[2 * LIMBS..]);
    }
}

/// A test table that takes each scalar multiplication's message off the bus.
#[derive(Clone, Copy)]
struct Sink(usize, &'static str);

impl<F: Field> BaseAir<F> for Sink {
    fn width(&self) -> usize {
        self.0
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Sink {
    fn eval(&self, builder: &mut AB) {
        let row: Vec<AB::Var> = builder.main().current_slice().to_vec();
        let (active, msg) = row.split_last().unwrap();
        builder.assert_bool(*active);
        let active: AB::Expr = (*active).into();
        builder.push_interaction(self.1, msg.iter().map(|&v| v.into()), p3_lookup::Count::bounded(-active, 1));
    }
}

#[derive(Clone)]
enum Table {
    Bytes(ByteTable),
    Mul(MulTest),
    Smul(ScalarMul<F>),
    Sink(Sink),
    FieldMul(crate::fieldmul::FieldMul),
    Perm(KeccakPerm),
    Hasher(Hasher),
    Xor(XorTable),
    Leaf(LeafHash),
    Merkle(Merkle<F>),
    H2p(H2pTest),
    Blake(blake::Blake2s),
    Sha(crate::sha256::Sha256),
    Sha512(crate::sha512::Sha512),
    Secp(crate::secp::SecpMul<F>),
    Pbkdf2(crate::pbkdf2::Pbkdf2),
}

impl BaseAir<F> for Table {
    fn width(&self) -> usize {
        match self {
            Table::Bytes(t) => <ByteTable as BaseAir<F>>::width(t),
            Table::Mul(t) => <MulTest as BaseAir<F>>::width(t),
            Table::Smul(t) => <ScalarMul<F> as BaseAir<F>>::width(t),
            Table::Sink(t) => <Sink as BaseAir<F>>::width(t),
            Table::FieldMul(t) => <crate::fieldmul::FieldMul as BaseAir<F>>::width(t),
            Table::Perm(t) => <KeccakPerm as BaseAir<F>>::width(t),
            Table::Hasher(t) => <Hasher as BaseAir<F>>::width(t),
            Table::Xor(t) => <XorTable as BaseAir<F>>::width(t),
            Table::Leaf(t) => <LeafHash as BaseAir<F>>::width(t),
            Table::Merkle(t) => <Merkle<F> as BaseAir<F>>::width(t),
            Table::H2p(t) => <H2pTest as BaseAir<F>>::width(t),
            Table::Blake(t) => <blake::Blake2s as BaseAir<F>>::width(t),
            Table::Sha(t) => <crate::sha256::Sha256 as BaseAir<F>>::width(t),
            Table::Sha512(t) => <crate::sha512::Sha512 as BaseAir<F>>::width(t),
            Table::Secp(t) => <crate::secp::SecpMul<F> as BaseAir<F>>::width(t),
            Table::Pbkdf2(t) => <crate::pbkdf2::Pbkdf2 as BaseAir<F>>::width(t),
        }
    }
    fn num_periodic_columns(&self) -> usize {
        match self {
            Table::Smul(t) => <ScalarMul<F> as BaseAir<F>>::num_periodic_columns(t),
            Table::Merkle(t) => <Merkle<F> as BaseAir<F>>::num_periodic_columns(t),
            Table::Sha(t) => <crate::sha256::Sha256 as BaseAir<F>>::num_periodic_columns(t),
            Table::Sha512(t) => <crate::sha512::Sha512 as BaseAir<F>>::num_periodic_columns(t),
            Table::Secp(t) => <crate::secp::SecpMul<F> as BaseAir<F>>::num_periodic_columns(t),
            _ => 0,
        }
    }
    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        match self {
            Table::Smul(t) => t.periodic_columns(),
            Table::Merkle(t) => t.periodic_columns(),
            Table::Sha(t) => t.periodic_columns(),
            Table::Sha512(t) => t.periodic_columns(),
            Table::Secp(t) => t.periodic_columns(),
            _ => std::borrow::Cow::Owned(vec![]),
        }
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Table::Bytes(t) => t.preprocessed_trace(),
            Table::Xor(t) => t.preprocessed_trace(),
            Table::Blake(t) => t.preprocessed_trace(),
            _ => None,
        }
    }
    fn preprocessed_width(&self) -> usize {
        match self {
            Table::Bytes(t) => <ByteTable as BaseAir<F>>::preprocessed_width(t),
            Table::Xor(t) => <XorTable as BaseAir<F>>::preprocessed_width(t),
            Table::Blake(t) => <blake::Blake2s as BaseAir<F>>::preprocessed_width(t),
            _ => 0,
        }
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Table::Blake(t) => <blake::Blake2s as BaseAir<F>>::main_next_row_columns(t),
            Table::Smul(t) => <ScalarMul<F> as BaseAir<F>>::main_next_row_columns(t),
            Table::Merkle(t) => <Merkle<F> as BaseAir<F>>::main_next_row_columns(t),
            Table::Perm(t) => <KeccakPerm as BaseAir<F>>::main_next_row_columns(t),
            _ => (0..<Self as BaseAir<F>>::width(self)).collect(),
        }
    }
}

impl<AB: AirBuilder<F = F> + PermutationAirBuilder + InteractionBuilder> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Table::Bytes(t) => t.eval(builder),
            Table::Mul(t) => t.eval(builder),
            Table::Smul(t) => t.eval(builder),
            Table::Sink(t) => t.eval(builder),
            Table::FieldMul(t) => t.eval(builder),
            Table::Perm(t) => t.eval(builder),
            Table::Hasher(t) => t.eval(builder),
            Table::Xor(t) => t.eval(builder),
            Table::Leaf(t) => t.eval(builder),
            Table::Merkle(t) => t.eval(builder),
            Table::H2p(t) => t.eval(builder),
            Table::Blake(t) => t.eval(builder),
            Table::Sha(t) => t.eval(builder),
            Table::Sha512(t) => t.eval(builder),
            Table::Secp(t) => t.eval(builder),
            Table::Pbkdf2(t) => t.eval(builder),
        }
    }
}

fn mul_trace(pairs: &[([u8; 32], [u8; 32])], counts: &mut ByteCounts) -> RowMajorMatrix<F> {
    let mut v = F::zero_vec(pairs.len() * W);
    for (row, (a, b)) in v.chunks_mut(W).zip(pairs) {
        for i in 0..LIMBS {
            row[i] = F::from_u8(a[i]);
            row[LIMBS + i] = F::from_u8(b[i]);
        }
        counts.add(a);
        counts.add(b);
        field25519::mul_witness(&a.map(|v| v as i64), &b.map(|v| v as i64), &mut row[2 * LIMBS..], counts);
    }
    RowMajorMatrix::new(v, W)
}

fn prove_muls(pairs: &[([u8; 32], [u8; 32])], queries: usize) -> Result<(), String> {
    let config = config_with(queries);
    let mut counts = ByteCounts::default();
    let mul = mul_trace(pairs, &mut counts);
    let byte_trace = counts.trace::<F>();
    let tables = vec![Table::Bytes(ByteTable), Table::Mul(MulTest)];
    let traces = [byte_trace, mul];
    let instances: Vec<_> = tables.iter().zip(&traces).map(|(air, trace)| StarkInstance { air, trace, public_values: vec![] }).collect();
    let data = ProverData::from_instances(&config, &instances).map_err(|e| format!("{e:?}"))?;
    let start = std::time::Instant::now();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let prove = start.elapsed();
    verify_batch(&config, &tables, &proof, &[vec![], vec![]], &data.common).map_err(|e| format!("{e:?}"))?;
    println!("{} multiplications: proved in {prove:?}", pairs.len());
    Ok(())
}

fn random_pairs(n: usize) -> Vec<([u8; 32], [u8; 32])> {
    let mut rng = rand::rng();
    (0..n)
        .map(|i| {
            let mut a: [u8; 32] = rng.random();
            let mut b: [u8; 32] = rng.random();
            if i == 0 {
                a = [0xff; 32];
                b = [0xff; 32];
            }
            if i == 1 {
                a = [0; 32];
                b = [0; 32];
            }
            (a, b)
        })
        .collect()
}

#[test]
fn field_muls_prove_and_verify() {
    let pairs = random_pairs(1 << 10);
    prove_muls(&pairs, 4).unwrap();
}

#[test]
fn a_wrong_product_is_refused() {
    let pairs = random_pairs(1 << 6);
    let config = config_with(4);
    let mut counts = ByteCounts::default();
    let mut mul = mul_trace(&pairs, &mut counts);
    // Change one byte of r on row 3: the limb equations no longer hold
    mul.values[3 * W + 2 * LIMBS] += F::ONE;
    let byte_trace = counts.trace::<F>();
    let tables = vec![Table::Bytes(ByteTable), Table::Mul(MulTest)];
    let traces = [byte_trace, mul];
    let instances: Vec<_> = tables.iter().zip(&traces).map(|(air, trace)| StarkInstance { air, trace, public_values: vec![] }).collect();
    let data = ProverData::from_instances(&config, &instances).unwrap();
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_batch(&config, &instances, &data).ok().map(|proof| verify_batch(&config, &tables, &proof, &[vec![], vec![]], &data.common).is_ok())
    }));
    assert!(!matches!(refused, Ok(Some(true))), "a wrong product verified");
}

fn prove_tables(tables: Vec<Table>, traces: Vec<RowMajorMatrix<F>>, queries: usize) -> Result<std::time::Duration, String> {
    let config = config_with(queries);
    let instances: Vec<_> = tables.iter().zip(&traces).map(|(air, trace)| StarkInstance { air, trace, public_values: vec![] }).collect();
    let data = ProverData::from_instances(&config, &instances).map_err(|e| format!("{e:?}"))?;
    let start = std::time::Instant::now();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let took = start.elapsed();
    let pvs = vec![vec![]; tables.len()];
    verify_batch(&config, &tables, &proof, &pvs, &data.common).map_err(|e| format!("{e:?}"))?;
    Ok(took)
}

#[test]
fn scalar_multiplications_match_dalek() {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
    let mut rng = rand::rng();
    let (gx, gy) = ed::generator();
    // x G for random x, then y P for that P: a fixed and a variable base
    let x: [u8; 32] = Scalar::from_bytes_mod_order(rng.random()).to_bytes();
    let y: [u8; 32] = Scalar::from_bytes_mod_order(rng.random()).to_bytes();
    let p_dalek = ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(x);
    let q_dalek = p_dalek * Scalar::from_bytes_mod_order(y);
    let affine = |pt: &curve25519_dalek::EdwardsPoint| {
        let c = pt.compress().to_bytes();
        let mut yb = c;
        yb[31] &= 0x7f;
        let yv = BigUint::from_bytes_le(&yb);
        (c[31] >> 7, yv)
    };
    let (px_sign, py) = affine(&p_dalek);
    // x of P from the dalek point, via our formulas' own normalisation below
    let jobs0 = vec![Job { scalar: x, x: gx.clone(), y: gy.clone(), active: true }];
    let mut counts = ByteCounts::default();
    let (_, res0) = smul::trace::<F>(&jobs0, &mut counts, &mut vec![]);
    let (px, py_ours) = ed::affine(&res0[0]);
    assert_eq!(py_ours, py, "x G differs from dalek");
    assert_eq!((px.to_bytes_le()[0] & 1), px_sign, "sign of x differs from dalek");
    let jobs = vec![jobs0[0].clone(), Job { scalar: y, x: px, y: py_ours, active: true }];
    let mut counts = ByteCounts::default();
    let mut muls = vec![];
    let (smul_trace, results) = smul::trace::<F>(&jobs, &mut counts, &mut muls);
    let mul_t = crate::fieldmul::trace::<F>(&muls, 256, &mut counts);
    let (_, qy) = ed::affine(&results[1]);
    assert_eq!(qy, affine(&q_dalek).1, "y P differs from dalek");
    let msgs: Vec<Vec<F>> = jobs.iter().zip(&results).map(|(j, r)| smul::message::<F>(j, r)).collect();
    let (sink, sink_t) = sink_trace(&msgs);
    let tables = vec![Table::Bytes(ByteTable), Table::Smul(ScalarMul::default()), Table::Sink(sink), Table::FieldMul(Default::default())];
    let traces = vec![counts.trace::<F>(), smul_trace, sink_t, mul_t];
    let took = prove_tables(tables, traces, 4).unwrap();
    println!("2 scalar multiplications (512 rows x {} columns): proved in {took:?}", smul::WIDTH);
}

#[test]
fn fixed_base_multiplications_match_the_general_table() {
    let mut rng = rand::rng();
    let (gx, gy) = ed::generator();
    let (hx, hy) = ed::decompress(&crate::migration::H_BYTES).unwrap();
    let mut jobs = vec![];
    for (x, y) in [(gx, gy), (hx, hy)] {
        for scalar in [[0u8; 32], [0xff; 32], rng.random(), rng.random()] {
            jobs.push(Job { scalar, x: x.clone(), y: y.clone(), active: true });
        }
    }
    let (_, fixed) = crate::fixedmul::trace::<F>(&jobs, 256, &mut vec![]);
    let (_, general) = smul::trace::<F>(&jobs, &mut ByteCounts::default(), &mut vec![]);
    for (a, b) in fixed.iter().zip(&general) {
        assert_eq!(ed::affine(a), ed::affine(b));
    }
}

#[test]
fn a_wrong_scalar_multiplication_is_refused() {
    let (gx, gy) = ed::generator();
    let jobs = vec![Job { scalar: [7; 32], x: gx.clone(), y: gy.clone(), active: true }];
    let mut counts = ByteCounts::default();
    let mut muls = vec![];
    let (smul_trace, results) = smul::trace::<F>(&jobs, &mut counts, &mut muls);
    let mul_t = crate::fieldmul::trace::<F>(&muls, 256, &mut counts);
    // claim a different result: the sink's message no longer matches what the table sends
    let mut wrong = results[0].clone();
    wrong.y[0] ^= 1;
    let (sink, sink_t) = sink_trace(&[smul::message::<F>(&jobs[0], &results[0])]);
    // the honest trace proves, so the refusal below is the wrong result's doing
    let fm = || Table::FieldMul(Default::default());
    prove_tables(vec![Table::Bytes(ByteTable), Table::Smul(ScalarMul::default()), Table::Sink(sink), fm()], vec![counts.trace::<F>(), smul_trace.clone(), sink_t, mul_t.clone()], 4).unwrap();
    let (sink, sink_t) = sink_trace(&[smul::message::<F>(&jobs[0], &wrong)]);
    let tables = vec![Table::Bytes(ByteTable), Table::Smul(ScalarMul::default()), Table::Sink(sink), fm()];
    let traces = vec![counts.trace::<F>(), smul_trace, sink_t, mul_t];
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove_tables(tables, traces, 4)));
    assert!(!matches!(r, Ok(Ok(_))), "a wrong result verified");
}

/// The sink's trace: one active row a message, padded to 64 rows (hiding needs more rows than queries x opening points x 8).
fn sink_trace(msgs: &[Vec<F>]) -> (Sink, RowMajorMatrix<F>) {
    let width = msgs[0].len() + 1;
    let mut v = vec![];
    for m in msgs {
        v.extend_from_slice(m);
        v.push(F::ONE);
    }
    let rows = msgs.len().next_power_of_two().max(64);
    v.resize(rows * width, F::ZERO);
    (Sink(width, smul::BUS), RowMajorMatrix::new(v, width))
}

fn tiny_keccak(msg: &[u8]) -> [u8; 32] {
    use tiny_keccak::Hasher as _;
    let mut k = tiny_keccak::Keccak::v256();
    k.update(msg);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

#[test]
fn keccak_blocks_match_monero_keccak() {
    let msgs: Vec<Vec<u8>> = vec![vec![], b"pq_notes".to_vec(), vec![7u8; 64], vec![0xab; 135]];
    let blocks: Vec<[u8; keccak::RATE]> = msgs.iter().map(|m| keccak::pad(m)).collect();
    let mut counts = ByteCounts::default();
    let (hasher_t, inputs, digests) = keccak::hasher_trace::<F>(&blocks, 64, &mut counts);
    for (m, d) in msgs.iter().zip(&digests) {
        assert_eq!(*d, tiny_keccak(m));
    }
    let perm_t = keccak::perm_trace::<F>(&inputs, 64);
    let sink_msgs: Vec<Vec<F>> = blocks.iter().zip(&digests).map(|(b, d)| b.iter().chain(d.iter()).map(|&v| F::from_u8(v)).collect()).collect();
    let (sink, sink_t) = sink_trace(&sink_msgs);
    let sink = Sink(sink.0, keccak::BUS);
    let tables = vec![Table::Bytes(ByteTable), Table::Perm(KeccakPerm), Table::Hasher(Hasher), Table::Sink(sink)];
    let traces = vec![counts.trace::<F>(), perm_t.clone(), hasher_t.clone(), sink_t];
    let took = prove_tables(tables, traces, 4).unwrap();
    println!("4 Keccak blocks: proved in {took:?}");

    // a wrong digest is refused
    let mut bad = sink_msgs.clone();
    bad[1][keccak::RATE] += F::ONE;
    let (sink, sink_t) = sink_trace(&bad);
    let tables = vec![Table::Bytes(ByteTable), Table::Perm(KeccakPerm), Table::Hasher(Hasher), Table::Sink(Sink(sink.0, keccak::BUS))];
    let traces = vec![counts.trace::<F>(), perm_t, hasher_t, sink_t];
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove_tables(tables, traces, 4)));
    assert!(!matches!(r, Ok(Ok(_))), "a wrong digest verified");
}

fn to_f(b: &[u8]) -> Vec<F> {
    b.iter().map(|&v| F::from_u8(v)).collect()
}

#[test]
fn leaf_and_merkle_path_match_the_relation() {
    let mut rng = rand::rng();
    let l = pq_relation::LegacyOutput {
        owner_commitment: rng.random(),
        amount_commitment: rng.random(),
        amount_commitment_valid: true,
        open_amount: 0,
        open_amount_valid: false,
        tx_key: rng.random(),
        tx_key_valid: true,
        tx_aux_key: [0; 32],
        tx_aux_key_valid: false,
        index: 3,
        encrypted_amount: rng.random(),
        encrypted_amount_valid: true,
        encrypted_mask_long: [0; 32],
        encrypted_amount_long: [0; 32],
        encrypted_mask_and_amount_long_valid: false,
    };
    let bytes_ = pq_relation::leaf_bytes(&l);
    assert_eq!(bytes_.len(), 7 + leaf::CONTENT);
    let content: [u8; leaf::CONTENT] = bytes_[7..].try_into().unwrap();
    let (digest, _) = leaf::hash(&content);
    assert_eq!(digest, pq_relation::leaf_hash(&l));
    let index: u64 = rng.random::<u32>() as u64;
    let siblings: Vec<[u8; 32]> = (0..merkle::DEPTH).map(|_| rng.random()).collect();
    let root = pq_relation::merkle_root_from_path(digest, index, &siblings).unwrap();

    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let (leaf_t, mut perms) = leaf::trace::<F>(&[content], 64, &mut counts, &mut xors);
    let (merkle_t, blocks, roots) = merkle::trace::<F>(&[merkle::Path { leaf: digest, index, siblings }], 64);
    assert_eq!(roots[0], root);
    let (hasher_t, inputs, _) = keccak::hasher_trace::<F>(&blocks, 64, &mut counts);
    perms.extend(inputs);
    let perm_t = keccak::perm_trace::<F>(&perms, 64);
    let (leaf_sink, leaf_sink_t) = sink_trace(&[to_f(&[&content[..], &digest[..]].concat())]);
    let (root_sink, root_sink_t) = sink_trace(&[to_f(&[digest, root].concat())]);
    let tables = vec![
        Table::Bytes(ByteTable),
        Table::Xor(XorTable),
        Table::Perm(KeccakPerm),
        Table::Hasher(Hasher),
        Table::Leaf(LeafHash),
        Table::Merkle(Merkle::default()),
        Table::Sink(Sink(leaf_sink.0, leaf::BUS)),
        Table::Sink(Sink(root_sink.0, merkle::BUS)),
    ];
    let traces = vec![counts.trace::<F>(), xors.trace::<F>(), perm_t, hasher_t, leaf_t, merkle_t, leaf_sink_t, root_sink_t];
    let took = prove_tables(tables, traces, 4).unwrap();
    println!("a leaf and a 32-level path ({} permutations): proved in {took:?}", perms.len());
}

/// A test table: hash-to-point of the row's 32 bytes, compressed, sent with the bytes on the "h2p" bus.
#[derive(Clone, Copy)]
struct H2pTest(usize);

fn h2p_ops<O: ed::Ops>(o: &mut O, s: &ed::Fe<O::T>) -> ed::Fe<O::T> {
    let (x, y) = ed::hash_to_point(o, s);
    let one = o.konst(&ed::fe(&BigUint::from(1u8)));
    let zero = o.konst(&vec![0; LIMBS]);
    ed::compress(o, &ed::Point { x, y, z: one, t: zero })
}

impl<F: Field> BaseAir<F> for H2pTest {
    fn width(&self) -> usize {
        self.0
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for H2pTest {
    fn eval(&self, builder: &mut AB) {
        let row: Vec<AB::Var> = builder.main().current_slice().to_vec();
        let s: Vec<AB::Expr> = row[1..33].iter().map(|&v| v.into()).collect();
        bytes::send(builder, &s);
        let active: AB::Expr = row[0].into();
        builder.assert_bool(active.clone());
        let enc = {
            let mut o = ed::Eval { builder: &mut *builder, cols: &row[33..], pos: 0, mul_gate: None };
            h2p_ops(&mut o, &s)
        };
        let msg: Vec<AB::Expr> = s.iter().cloned().chain(enc).collect();
        builder.push_interaction("h2p", msg, p3_lookup::Count::bounded(active, 1));
    }
}

fn h2p_trace(inputs: &[[u8; 32]], rows: usize, counts: &mut ByteCounts) -> (H2pTest, RowMajorMatrix<F>, Vec<[u8; 32]>) {
    let width = {
        let mut scratch = ByteCounts::default();
        let mut buf = vec![F::ZERO; 200_000];
        let mut o = ed::Witness { row: &mut buf, pos: 0, counts: &mut scratch, muls: None };
        h2p_ops(&mut o, &vec![1; 32]);
        33 + o.pos
    };
    let mut v = F::zero_vec(rows * width);
    let mut encs = vec![];
    for (r, row) in v.chunks_mut(width).enumerate() {
        let (s, active) = match inputs.get(r) {
            Some(s) => (*s, true),
            None => ([0u8; 32], false),
        };
        row[0] = F::from_bool(active);
        for i in 0..32 {
            row[1 + i] = F::from_u8(s[i]);
        }
        counts.add(&s);
        let mut o = ed::Witness { row: &mut row[33..], pos: 0, counts, muls: None };
        let enc = h2p_ops(&mut o, &s.map(|b| b as i64).to_vec());
        if active {
            encs.push(enc.iter().map(|&b| b as u8).collect::<Vec<_>>().try_into().unwrap());
        }
    }
    (H2pTest(width), RowMajorMatrix::new(v, width), encs)
}

#[test]
fn hash_to_point_matches_crypto_ops() {
    let mut rng = rand::rng();
    let mut inputs: Vec<[u8; 32]> = (0..14).map(|_| rng.random()).collect();
    inputs.push([0xff; 32]); // above p: reduced first
    inputs.push([0; 32]);
    let mut counts = ByteCounts::default();
    let (table, t, encs) = h2p_trace(&inputs, 64, &mut counts);
    for (s, enc) in inputs.iter().zip(&encs) {
        let want = pq_relation::hash_to_point::ge_fromfe_frombytes_vartime(s).compress().to_bytes();
        assert_eq!(*enc, want, "hash to point differs for {s:02x?}");
    }
    let msgs: Vec<Vec<F>> = inputs.iter().zip(&encs).map(|(s, e)| to_f(&[&s[..], &e[..]].concat())).collect();
    let (sink, sink_t) = sink_trace(&msgs);
    let tables = vec![Table::Bytes(ByteTable), Table::H2p(table), Table::Sink(Sink(sink.0, "h2p"))];
    let took = prove_tables(tables, vec![counts.trace::<F>(), t, sink_t], 4).unwrap();
    println!("{} hashes to point ({} columns): proved in {took:?}", inputs.len(), table.0);
}

#[test]
fn blake2s_amount_commitment_matches_the_relation() {
    let mut rng = rand::rng();
    let r: [u8; 32] = rng.random();
    let amount: u64 = rng.random();
    let words = |b: &[u8; 32]| -> [u32; 8] { core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())) };
    let job = blake::Job { tag: 3, c: [amount as u32, (amount >> 32) as u32, 0], a: words(&r), b: [0; 8] };
    let table = blake::Blake2s::new(1, 64);
    let (t, digests) = blake::trace::<F>(&table, &[job]);
    let got: Vec<u8> = digests[0].iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(got, pq_relation::transfer::amount_commitment(amount, &r).to_vec());
    let (sink, sink_t) = sink_trace(&[blake::message::<F>(&job, &digests[0])]);
    let tables = vec![Table::Blake(table), Table::Sink(Sink(sink.0, blake::BUS))];
    let took = prove_tables(tables, vec![t, sink_t], 4).unwrap();
    println!("a BLAKE2s amount commitment: proved in {took:?}");
}

/// A valid spend-key (path 0) migration of an output with a hidden amount, made with curve25519-dalek.
fn path0_input() -> pq_relation::Input {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as G, edwards::CompressedEdwardsY, Scalar};
    let mut rng = rand::rng();
    let x = Scalar::from_bytes_mod_order(rng.random());
    let owner = (G * x).compress().to_bytes();
    let ki = (x * pq_relation::hash_to_point::hash_to_ec(&owner)).compress().to_bytes();
    let amount: u64 = rng.random::<u32>() as u64 * 1000;
    let z = Scalar::from_bytes_mod_order(rng.random());
    let h = CompressedEdwardsY(crate::migration::H_BYTES).decompress().unwrap();
    let amount_c = (G * z + h * Scalar::from(amount)).compress().to_bytes();
    let output = pq_relation::LegacyOutput {
        owner_commitment: owner,
        amount_commitment: amount_c,
        amount_commitment_valid: true,
        tx_key: rng.random(),
        tx_key_valid: true,
        index: 1,
        encrypted_amount: rng.random(),
        encrypted_amount_valid: true,
        ..Default::default()
    };
    let r: [u8; 32] = rng.random();
    let input = pq_relation::Input {
        statement: pq_relation::Statement {
            legacy_key_image: ki,
            pq_owner_commitment: rng.random(),
            pq_amount_commitment: pq_relation::transfer::amount_commitment(amount, &r),
            path: 0,
        },
        witness: pq_relation::Witness {
            output,
            leaf_index: rng.random::<u32>() as u64,
            merkle_path: (0..merkle::DEPTH).map(|_| rng.random()).collect(),
            output_secret_key: x.to_bytes(),
            amount,
            pq_amount_randomness: r,
            amount_mask: z.to_bytes(),
            amount_mask_valid: true,
            view_secret_key: [0; 32],
            tx_key_used: false,
            tx_aux_key_used: false,
            view_secret_key_valid: false,
            key_derivation_scheme: 0,
            seed_derived: vec![],
            spend_secret_key: [0; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
            address_secret_key: [0; 32],
            key_derivation_valid: false,
        },
    };
    pq_relation::relation(&input).expect("the reference relation accepts the test input");
    input
}

#[test]
fn a_spend_key_migration_proves_and_verifies() {
    // PQM_TRACE=1: Plonky3's timing tree on stderr
    if std::env::var("PQM_TRACE").is_ok() {
        use tracing_subscriber::layer::SubscriberExt;
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::Registry::default()
                .with(tracing_subscriber::EnvFilter::new("info"))
                .with(tracing_forest::ForestLayer::default()),
        );
    }
    let input = path0_input();
    let start = std::time::Instant::now();
    let proof = crate::prover::prove(&input).unwrap();
    let took = start.elapsed();
    let start = std::time::Instant::now();
    let public = crate::prover::verify(&proof).unwrap();
    println!("migration proof: {} bytes, proved in {took:?}, checked in {:?}", proof.len(), start.elapsed());
    assert_eq!(public, pq_relation::relation(&input).unwrap());

    // another key image in the public values: refused
    // only the ten tables every proof has
    assert_eq!(u32::from_le_bytes(proof[4..8].try_into().unwrap()).count_ones(), 11);
    let mut bad = proof.clone();
    bad[crate::prover::HEAD + 11 + pq_relation::BATCH_HEADER] ^= 1;
    assert!(crate::prover::verify(&bad).is_err(), "a changed key image verified");

    // a table set without the migration, field multiplication or fixed-base table, or with the secp256k1 table
    // added: refused
    for (byte, bit) in [(6, 2), (5, 1), (6, 0), (5, 0)] {
        let mut bad = proof.clone();
        bad[byte] ^= 1 << bit;
        assert!(crate::prover::verify(&bad).is_err(), "a changed table set verified");
    }

    // another blowup in the header, allowed or not: refused
    assert_eq!(proof[8], 4);
    for lb in [3, 5, 6, 7] {
        let mut bad = proof.clone();
        bad[8] = lb;
        assert!(crate::prover::verify(&bad).is_err(), "a changed blowup verified");
    }
}

/// A proof at a larger blowup is smaller, and the verifier takes the blowup from the proof.
#[test]
fn a_larger_blowup_proves_and_verifies() {
    let input = path0_input();
    let lb = std::env::var("PQM_PROVE_BLOWUP").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    let s = crate::prover::Settings { log_blowup: lb, ..Default::default() };
    let start = std::time::Instant::now();
    let proof = crate::prover::prove_settings(&input, &s).unwrap();
    println!("blowup 2^{lb}: {} bytes, proved in {:?}", proof.len(), start.elapsed());
    assert_eq!(proof[8] as usize, lb);
    assert_eq!(crate::prover::verify(&proof).unwrap(), pq_relation::relation(&input).unwrap());
}

#[test]
#[ignore]
fn table_widths() {
    // PQM_BATCH spend key migrations (1 when unset)
    let n = std::env::var("PQM_BATCH").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let batch = batch_of((0..n).map(|_| path0_input()).collect());
    let (present, traces, _, _) = crate::prover::traces(&batch, &Default::default(), None).unwrap();
    let names = ["bytes", "xor", "keccak-f", "hasher", "leaf", "merkle", "smul", "blake2s", "fixedmul", "fieldmul", "fieldmul", "fieldmul", "sha256", "sha256", "sha256", "sha512", "secp", "pbkdf2", "migration"];
    let mut cells = 0;
    for (n, t) in (0..names.len()).filter(|i| present >> i & 1 == 1).map(|i| names[i]).zip(&traces) {
        let h = p3_matrix::Matrix::height(t);
        cells += h * t.width;
        println!("{n:10} {h:7} rows x {:6} columns", t.width);
    }
    println!("{cells} cells");
}

/// How a path 1 or 2 test output was made.
struct Scan {
    path: u8,
    scheme: u8,
    aux: bool,
    long: bool,
    index: u64,
    sub: (u32, u32),
    /// polyseed's PBKDF2 rounds: fewer than 10000 makes an input only the matching test settings accept
    rounds: usize,
}

/// An output received the wallet2 way (R = r G, k = Hs(8 v R || varint(index)), x = k + s), with keys from seed
/// bytes, and the input of its migration on `path`.
fn scan_input(c: Scan) -> pq_relation::Input {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as G, edwards::CompressedEdwardsY, Scalar};
    use pq_relation::kdf;
    let mut rng = rand::rng();
    let hs = |parts: &[&[u8]]| Scalar::from_bytes_mod_order(pq_relation::keccak(parts));
    let seed: Vec<u8> = (0..kdf::seed_len(c.scheme).unwrap()).map(|_| rng.random()).collect();
    let (spend, view) = if c.scheme == kdf::POLYSEED && c.rounds != crate::pbkdf2::POLYSEED_ROUNDS {
        let job = crate::pbkdf2::Job { password: seed[..32].try_into().unwrap(), salt: seed[32..].try_into().unwrap() };
        let spend = Scalar::from_bytes_mod_order(crate::scan::pbkdf2_rounds(&job, c.rounds)).to_bytes();
        (spend, hs(&[&spend]).to_bytes())
    } else {
        kdf::derive_keys(c.scheme, &seed).unwrap()
    };
    let m = if c.sub == (0, 0) {
        Scalar::ZERO
    } else {
        hs(&[b"SubAddr\0", &view, &c.sub.0.to_le_bytes(), &c.sub.1.to_le_bytes()])
    };
    let s = Scalar::from_bytes_mod_order(spend) + m;
    let r = Scalar::from_bytes_mod_order(rng.random());
    let big_r = (G * r).compress().to_bytes();
    let d = (Scalar::from_bytes_mod_order(view) * CompressedEdwardsY(big_r).decompress().unwrap()).mul_by_cofactor().compress();
    let mut dk = d.to_bytes().to_vec();
    let mut v = c.index;
    while v >= 0x80 {
        dk.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    dk.push(v as u8);
    let k = hs(&[&dk]);
    let x = k + s;
    let owner = (G * x).compress().to_bytes();
    let ki = (x * pq_relation::hash_to_point::hash_to_ec(&owner)).compress().to_bytes();
    let amount: u64 = rng.random::<u32>() as u64 * 1000 + 7;
    let mut output = pq_relation::LegacyOutput {
        owner_commitment: owner,
        amount_commitment_valid: true,
        index: c.index,
        ..Default::default()
    };
    if c.aux {
        output.tx_aux_key = big_r;
        output.tx_aux_key_valid = true;
        output.tx_key = rng.random();
        output.tx_key_valid = true;
    } else {
        output.tx_key = big_r;
        output.tx_key_valid = true;
    }
    let z = if c.long {
        let first = hs(&[&k.to_bytes()]);
        let second = hs(&[&first.to_bytes()]);
        let z = Scalar::from_bytes_mod_order(rng.random());
        output.encrypted_mask_long = (z + first).to_bytes();
        output.encrypted_amount_long = (Scalar::from(amount) + second).to_bytes();
        output.encrypted_mask_and_amount_long_valid = true;
        z
    } else {
        let pad = pq_relation::keccak(&[b"amount", &k.to_bytes()]);
        for i in 0..8 {
            output.encrypted_amount[i] = amount.to_le_bytes()[i] ^ pad[i];
        }
        output.encrypted_amount_valid = true;
        hs(&[b"commitment_mask", &k.to_bytes()])
    };
    let h = CompressedEdwardsY(crate::migration::H_BYTES).decompress().unwrap();
    output.amount_commitment = (G * z + h * Scalar::from(amount)).compress().to_bytes();
    let rpq: [u8; 32] = rng.random();
    let input = pq_relation::Input {
        statement: pq_relation::Statement {
            legacy_key_image: ki,
            pq_owner_commitment: rng.random(),
            pq_amount_commitment: pq_relation::transfer::amount_commitment(amount, &rpq),
            path: c.path,
        },
        witness: pq_relation::Witness {
            output,
            leaf_index: rng.random::<u32>() as u64,
            merkle_path: (0..merkle::DEPTH).map(|_| rng.random()).collect(),
            output_secret_key: x.to_bytes(),
            amount,
            pq_amount_randomness: rpq,
            amount_mask: z.to_bytes(),
            amount_mask_valid: true,
            view_secret_key: view,
            tx_key_used: !c.aux,
            tx_aux_key_used: c.aux,
            view_secret_key_valid: true,
            key_derivation_scheme: c.scheme,
            seed_derived: seed,
            spend_secret_key: spend,
            subaddress_major: c.sub.0,
            subaddress_minor: c.sub.1,
            address_secret_key: s.to_bytes(),
            key_derivation_valid: c.path == 2,
        },
    };
    if c.scheme != pq_relation::kdf::POLYSEED || c.rounds == crate::pbkdf2::POLYSEED_ROUNDS {
        pq_relation::relation(&input).expect("the reference relation accepts the test input");
    }
    input
}

/// A migration the prover cannot make a valid proof of: the trace generator stops, or the proof fails.
fn refused(input: &pq_relation::Input) -> bool {
    let input = input.clone();
    let r = std::panic::catch_unwind(move || crate::prover::prove(&input).and_then(|p| crate::prover::verify(&p).map(|_| ())));
    !matches!(r, Ok(Ok(())))
}

fn prove_and_check(name: &str, input: &pq_relation::Input) {
    let start = std::time::Instant::now();
    let proof = crate::prover::prove(input).unwrap();
    let took = start.elapsed();
    let pv = crate::prover::verify(&proof).unwrap();
    let want = pq_relation::relation(input).unwrap();
    assert_eq!(pv.statement_key_image, want.statement_key_image);
    assert_eq!(pv.path, want.path);
    println!("{name}: {} bytes, proved in {took:?}", proof.len());
}

#[test]
fn a_view_key_migration_proves_and_verifies() {
    use pq_relation::kdf;
    // aux tx key, long amount encryption, a two-byte varint
    let input = scan_input(Scan { path: 1, scheme: kdf::LEDGER, aux: true, long: true, index: 300, sub: (0, 0), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("path 1", &input);
    // a wrong view key is refused
    let mut bad = input.clone();
    bad.witness.view_secret_key[0] ^= 1;
    assert!(refused(&bad));
}

#[test]
fn seed_migrations_prove_and_verify() {
    use pq_relation::kdf;
    let a = scan_input(Scan { path: 2, scheme: kdf::LEDGER, aux: false, long: false, index: 5, sub: (2, 7), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("path 2, ledger, subaddress", &a);
    let b = scan_input(Scan { path: 2, scheme: kdf::MYMONERO, aux: false, long: false, index: 1 << 40, sub: (0, 0), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("path 2, mymonero", &b);
    // a wrong address secret is refused
    let mut bad = a.clone();
    bad.witness.address_secret_key[3] ^= 1;
    assert!(refused(&bad));
}

#[test]
fn a_trezor_migration_proves_and_verifies() {
    use pq_relation::kdf;
    let a = scan_input(Scan { path: 2, scheme: kdf::TREZOR, aux: true, long: false, index: 77, sub: (1, 0), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("path 2, trezor", &a);
    // a changed seed byte in the second SHA-512 block is refused
    let mut bad = a.clone();
    bad.witness.seed_derived[150] ^= 1;
    assert!(refused(&bad));
}


#[test]
fn a_cake_migration_proves_and_verifies() {
    use pq_relation::kdf;
    let a = scan_input(Scan { path: 2, scheme: kdf::CAKE, aux: false, long: true, index: 4, sub: (0, 0), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("path 2, cake", &a);
    // a changed chain code is refused
    let mut bad = a.clone();
    bad.witness.seed_derived[40] ^= 1;
    assert!(refused(&bad));
}

#[test]
fn sha256_compressions_match_sha2() {
    use crate::sha256;
    use sha2::digest::generic_array::GenericArray;
    let mut rng = rand::rng();
    let jobs: Vec<sha256::Job> = (0..3).map(|_| sha256::Job { h: rng.random(), m: rng.random() }).collect();
    let mut counts = ByteCounts::default();
    let (t, digests) = sha256::trace::<F>(&jobs, 64, &mut counts);
    for (job, d) in jobs.iter().zip(&digests) {
        let mut st = job.h;
        let block: Vec<u8> = job.m.iter().flat_map(|w| w.to_be_bytes()).collect();
        sha2::compress256(&mut st, &[GenericArray::clone_from_slice(&block)]);
        assert_eq!(&st, d);
    }
    let msgs: Vec<Vec<F>> = jobs.iter().zip(&digests).map(|(j, d)| sha256::message::<F>(j, d)).collect();
    let (sink, sink_t) = sink_trace(&msgs);
    let sink = Sink(sink.0, sha256::BUS);
    let tables = vec![Table::Bytes(ByteTable), Table::Sha(sha256::Sha256::default()), Table::Sink(sink)];
    let took = prove_tables(tables.clone(), vec![counts.trace::<F>(), t.clone(), sink_t.clone()], 4).unwrap();
    println!("3 SHA-256 compressions: proved in {took:?}");
    // a wrong digest is refused
    let mut bad = msgs.clone();
    bad[1][60] += F::ONE;
    let (_, bad_t) = sink_trace(&bad);
    assert!(prove_tables(tables, vec![counts.trace::<F>(), t, bad_t], 4).is_err());
}

#[test]
fn sha512_compressions_match_sha2() {
    use sha2::Digest as _;
    use crate::sha512;
    use sha2::digest::generic_array::GenericArray;
    let mut rng = rand::rng();
    let mut jobs: Vec<sha512::Job> = (0..2).map(|_| sha512::Job { h: rng.random(), m: rng.random() }).collect();
    // and the two compressions of a 192-byte message, as the trezor scheme hashes its seed
    let seed: Vec<u8> = (0..192).map(|_| rng.random()).collect();
    let (two, d) = sha512::jobs(&seed);
    let want: [u8; 64] = sha2::Sha512::digest(&seed).into();
    assert_eq!(d.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>(), want);
    jobs.extend(two);
    let mut counts = ByteCounts::default();
    let (t, digests) = sha512::trace::<F>(&jobs, 256, &mut counts);
    for (job, d) in jobs.iter().zip(&digests) {
        let mut st = job.h;
        let block: Vec<u8> = job.m.iter().flat_map(|w| w.to_be_bytes()).collect();
        sha2::compress512(&mut st, &[GenericArray::clone_from_slice(&block)]);
        assert_eq!(&st, d);
    }
    let msgs: Vec<Vec<F>> = jobs.iter().zip(&digests).map(|(j, d)| sha512::message::<F>(j, d)).collect();
    let (sink, sink_t) = sink_trace(&msgs);
    let sink = Sink(sink.0, sha512::BUS);
    let tables = vec![Table::Bytes(ByteTable), Table::Sha512(sha512::Sha512::default()), Table::Sink(sink)];
    let took = prove_tables(tables.clone(), vec![counts.trace::<F>(), t.clone(), sink_t.clone()], 4).unwrap();
    println!("4 SHA-512 compressions: proved in {took:?}");
    // a wrong digest is refused
    let mut bad = msgs.clone();
    bad[3][100] += F::ONE;
    let (_, bad_t) = sink_trace(&bad);
    assert!(prove_tables(tables, vec![counts.trace::<F>(), t, bad_t], 4).is_err());
}

#[test]
fn secp256k1_multiplications_match_k256() {
    use crate::secp;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let mut rng = rand::rng();
    let mut scalars: Vec<[u8; 32]> = (0..1).map(|_| rng.random()).collect();
    scalars[0][31] &= 0x7f; // below n
    scalars.push({ let mut one = [0u8; 32]; one[0] = 1; one });
    let mut counts = ByteCounts::default();
    let (t, outs) = secp::trace::<F>(&scalars, &mut counts);
    for (s, out) in scalars.iter().zip(&outs) {
        let mut be = *s;
        be.reverse();
        let sk = k256::SecretKey::from_slice(&be).unwrap();
        let enc = sk.public_key().to_encoded_point(false);
        let (x, y) = secp::affine(out);
        assert_eq!(BigUint::from_bytes_be(enc.x().unwrap()), x);
        assert_eq!(BigUint::from_bytes_be(enc.y().unwrap()), y);
    }
    let msgs: Vec<Vec<F>> = scalars.iter().zip(&outs).map(|(s, o)| secp::message::<F>(s, o)).collect();
    let (sink, sink_t) = sink_trace(&msgs);
    let sink = Sink(sink.0, secp::BUS);
    let tables = vec![Table::Bytes(ByteTable), Table::Secp(secp::SecpMul::default()), Table::Sink(sink)];
    let took = prove_tables(tables.clone(), vec![counts.trace::<F>(), t.clone(), sink_t.clone()], 4).unwrap();
    println!("2 secp256k1 multiplications: proved in {took:?}");
    let mut bad = msgs.clone();
    bad[0][40] += F::ONE;
    let (_, bad_t) = sink_trace(&bad);
    assert!(prove_tables(tables, vec![counts.trace::<F>(), t, bad_t], 4).is_err());
}

#[test]
fn pbkdf2_matches_the_pbkdf2_crate() {
    use crate::{pbkdf2, sha256};
    let mut rng = rand::rng();
    let job = pbkdf2::Job { password: rng.random(), salt: rng.random() };
    let table = pbkdf2::Pbkdf2::whole(3);
    let mut counts = ByteCounts::default();
    let mut xors = XorCounts::default();
    let made = pbkdf2::trace::<F>(&table, Some(&job), &pbkdf2::Ends::default(), 64, &mut counts, &mut xors).unwrap();
    let (pt, sha_jobs, out) = (made.trace, made.sha, made.end.acc);
    let mut want = [0u8; 32];
    ::pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(&job.password, &job.salt, 3, &mut want).unwrap();
    assert_eq!(out, want);
    let (st, _) = sha256::trace::<F>(&sha_jobs, 64, &mut counts);
    let msgs = vec![pbkdf2::message::<F>(&job, &out)];
    let (sink, sink_t) = sink_trace(&msgs);
    let tables = vec![
        Table::Bytes(ByteTable),
        Table::Xor(XorTable),
        Table::Sha(sha256::Sha256::default()),
        Table::Pbkdf2(table),
        Table::Sink(Sink(sink.0, pbkdf2::BUS)),
    ];
    let took = prove_tables(tables.clone(), vec![counts.trace::<F>(), xors.trace::<F>(), st.clone(), pt.clone(), sink_t], 4).unwrap();
    println!("PBKDF2, 3 rounds: proved in {took:?}");
    let mut bad = msgs.clone();
    bad[0][50] += F::ONE;
    let (_, bad_t) = sink_trace(&bad);
    assert!(prove_tables(tables, vec![counts.trace::<F>(), xors.trace::<F>(), st, pt, bad_t], 4).is_err());
}

#[test]
fn a_polyseed_migration_with_few_rounds_proves_and_verifies() {
    use crate::prover::{prove_settings, verify_settings, Settings};
    use pq_relation::kdf;
    let rounds = 4;
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds });
    let s = Settings { polyseed_rounds: rounds, ..Settings::default() };
    let start = std::time::Instant::now();
    let proof = prove_settings(&input, &s).unwrap();
    println!("polyseed, {rounds} rounds: {} bytes, proved in {:?}", proof.len(), start.elapsed());
    let pv = verify_settings(&proof, &s).unwrap();
    assert_eq!(pv.statement_key_image, input.statement.legacy_key_image);
    // the same proof under polyseed's real round count is refused
    assert!(verify_settings(&proof, &Settings::default()).is_err());
}

#[test]
fn a_polyseed_migration_in_segments_proves_and_verifies() {
    use crate::prover::{verify_migrations, Settings};
    use crate::segment::{prove_batch_in_segments, verify_with_segments};
    use pq_relation::kdf;
    // 40 rounds in segments of 19: rounds 1-19 and 20-38 as segments, 39 (one left over) and 40 in the migration proof
    let rounds = 40;
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds });
    let s = Settings { polyseed_rounds: rounds, ..Settings::default() };
    let batch = pq_relation::MigrationBatch { inputs: vec![input.clone()], notes_hash: [0; 32] };
    let start = std::time::Instant::now();
    let (segs, proof) = prove_batch_in_segments(&batch, &s, 19).unwrap();
    println!("polyseed, {rounds} rounds in {} segments and the migration proof: {:?} bytes, proved in {:?}", segs.len(), segs.iter().map(Vec::len).chain([proof.len()]).collect::<Vec<_>>(), start.elapsed());
    assert_eq!(segs.len(), 2);
    let pv = verify_with_segments(&proof, &segs, &s).unwrap();
    assert_eq!(pv.items[0].statement_key_image, input.statement.legacy_key_image);
    // the migration proof alone, without its segments, is refused
    assert!(verify_migrations(&proof, &s).is_err());
    assert!(verify_with_segments(&proof, &[], &s).is_err());
    // a segment left out, the segments swapped, or one twice
    assert!(verify_with_segments(&proof, &segs[1..], &s).is_err());
    assert!(verify_with_segments(&proof, &[segs[1].clone(), segs[0].clone()], &s).is_err());
    assert!(verify_with_segments(&proof, &[segs[0].clone(), segs[0].clone()], &s).is_err());
    // a changed commitment in a segment's header, or in the migration proof's
    let mut bad = segs[0].clone();
    bad[60] ^= 1;
    assert!(verify_with_segments(&proof, &[bad, segs[1].clone()], &s).is_err());
    // as one bundle
    let b = crate::segment::bundle(&segs, &proof);
    assert_eq!(crate::segment::verify_any(&b, &s).unwrap(), pv);
    assert!(crate::segment::verify_any(&b[..b.len() - 1], &s).is_err());
    assert!(crate::segment::verify_any(&crate::segment::bundle(&segs[..1], &proof), &s).is_err());
    // segments of another derivation (another seed) do not chain into this proof
    let other = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 3, sub: (0, 1), rounds });
    let (osegs, _) = prove_batch_in_segments(&pq_relation::MigrationBatch { inputs: vec![other], notes_hash: [0; 32] }, &s, 19).unwrap();
    assert!(verify_with_segments(&proof, &osegs, &s).is_err());
    // segments of 13: 1-13, 14-26 and 27-39, and only round 40 in the migration proof
    let (segs, proof) = prove_batch_in_segments(&batch, &s, 13).unwrap();
    assert_eq!(segs.len(), 3);
    assert_eq!(verify_with_segments(&proof, &segs, &s).unwrap(), pv);
}

/// Polyseed's 10000 rounds in segments of `PQM_PIECE` (default 1000) rounds: the size, time and memory of each part.
#[test]
#[ignore]
fn a_polyseed_migration_in_segments_full() {
    use crate::prover::Settings;
    use crate::segment::{prove_batch_in_segments, verify_with_segments};
    use pq_relation::kdf;
    let piece: usize = std::env::var("PQM_PIECE").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    let batch = pq_relation::MigrationBatch { inputs: vec![input], notes_hash: [0; 32] };
    // the wallet's settings (blowup 8), or PQM_LOG_BLOWUP
    let s = crate::segment::settings_for(&batch);
    let start = std::time::Instant::now();
    let (segs, proof) = prove_batch_in_segments(&batch, &s, piece).unwrap();
    let took = start.elapsed();
    let start = std::time::Instant::now();
    // the verifier takes the blowup from each proof
    verify_with_segments(&proof, &segs, &Settings::default()).unwrap();
    let total: usize = segs.iter().map(Vec::len).sum::<usize>() + proof.len();
    println!("polyseed at blowup {}, in segments of {piece}: {} segments of {:?} bytes, migration proof {} bytes, {} bytes in all; proved in {took:?}, checked in {:?}",
        1 << s.log_blowup, segs.len(), segs.first().map(Vec::len), proof.len(), total, start.elapsed());
}

/// One part of a Polyseed migration by itself, for its memory (/usr/bin/time -v): the second segment of `PQM_PIECE`
/// rounds (default 500), or with PQM_PART=migration the migration proof that proves the last round.
#[test]
#[ignore]
fn one_part_of_a_polyseed_migration() {
    use crate::{pbkdf2, prover, segment};
    use pq_relation::kdf;
    let piece: usize = std::env::var("PQM_PIECE").ok().and_then(|v| v.parse().ok()).unwrap_or(500);
    let rounds = pbkdf2::POLYSEED_ROUNDS;
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds });
    let s = prover::Settings::default();
    let seed = &input.witness.seed_derived;
    let job = pbkdf2::Job { password: seed[..32].try_into().unwrap(), salt: seed[32..64].try_into().unwrap() };
    let r = [7u8; 32];
    let start = std::time::Instant::now();
    let (name, bytes) = if std::env::var("PQM_PART").as_deref() == Ok("migration") {
        let st = pbkdf2::state_after(&job, rounds - 1);
        let tail = prover::Tail { from: rounds, start: st, r, c: pbkdf2::commitment_jobs(&job, &st, &r).1 };
        let batch = pq_relation::MigrationBatch { inputs: vec![input], notes_hash: [0; 32] };
        ("migration proof".to_string(), prover::prove_migrations_tail(&batch, &s, Some(&tail)).unwrap())
    } else {
        let st = pbkdf2::state_after(&job, piece);
        (format!("segment of {piece} rounds"), segment::prove(&job, piece + 1, 2 * piece, Some((st, r)), Some([8; 32]), &s).unwrap().0)
    };
    println!("{name}, blowup {}: {} bytes, proved in {:?}", 1 << s.log_blowup, bytes.len(), start.elapsed());
}

/// Polyseed's 10000 rounds: about 20000 SHA-256 compressions, too big for a laptop.
#[test]
#[ignore]
fn a_polyseed_migration_proves_and_verifies() {
    use pq_relation::kdf;
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    prove_and_check("polyseed", &input);
}

/// Puts the inputs' outputs at leaves 0 to n - 1 of one tree.
fn one_root(inputs: &mut [pq_relation::Input]) {
    let mut rng = rand::rng();
    let m = inputs.len().next_power_of_two();
    let k = m.trailing_zeros() as usize;
    let mut levels = vec![(0..m).map(|i| inputs.get(i).map(|x| pq_relation::leaf_hash(&x.witness.output)).unwrap_or([0; 32])).collect::<Vec<_>>()];
    for l in 0..k {
        let next = levels[l].chunks(2).map(|p| pq_relation::keccak(&[&p[0], &p[1]])).collect();
        levels.push(next);
    }
    let top: Vec<[u8; 32]> = (k..merkle::DEPTH).map(|_| rng.random()).collect();
    for (i, input) in inputs.iter_mut().enumerate() {
        input.witness.leaf_index = i as u64;
        input.witness.merkle_path = (0..k).map(|l| levels[l][(i >> l) ^ 1]).chain(top.iter().copied()).collect();
    }
}

fn batch_of(mut inputs: Vec<pq_relation::Input>) -> pq_relation::MigrationBatch {
    one_root(&mut inputs);
    pq_relation::MigrationBatch { inputs, notes_hash: rand::rng().random() }
}

fn prove_batch_and_check(name: &str, batch: &pq_relation::MigrationBatch) -> Vec<u8> {
    use crate::prover::{prove_migrations, verify_migrations};
    let s = crate::prover::Settings::default();
    let start = std::time::Instant::now();
    let proof = prove_migrations(batch, &s).unwrap();
    let took = start.elapsed();
    let start = std::time::Instant::now();
    let public = verify_migrations(&proof, &s).unwrap();
    println!("{name}: {} migrations, {} bytes, proved in {took:?}, checked in {:?}", batch.inputs.len(), proof.len(), start.elapsed());
    assert_eq!(public, pq_relation::batch_relation(batch).unwrap());
    proof
}

#[test]
fn a_batch_of_migrations_proves_and_verifies() {
    let batch = batch_of((0..3).map(|_| path0_input()).collect());
    let proof = prove_batch_and_check("batch", &batch);
    let s = crate::prover::Settings::default();
    let n = u32::from_le_bytes(proof[4..8].try_into().unwrap()).count_ones() as usize;
    let at = crate::prover::HEAD + n + pq_relation::BATCH_HEADER;
    let item = pq_relation::BATCH_ITEM;

    // two statements swapped, a changed notes hash, one statement fewer: refused
    let mut bad = proof.clone();
    let (a, b) = (bad[at..at + item].to_vec(), bad[at + item..at + 2 * item].to_vec());
    bad[at..at + item].copy_from_slice(&b);
    bad[at + item..at + 2 * item].copy_from_slice(&a);
    assert!(crate::prover::verify_migrations(&bad, &s).is_err(), "swapped statements verified");
    let mut bad = proof.clone();
    bad[crate::prover::HEAD + n + 40] ^= 1;
    assert!(crate::prover::verify_migrations(&bad, &s).is_err(), "a changed notes hash verified");
    let mut bad = proof.clone();
    bad[at - 4] -= 1;
    bad.drain(at + 2 * item..at + 3 * item);
    assert!(crate::prover::verify_migrations(&bad, &s).is_err(), "a batch with a statement left out verified");

    // a key image twice, or two roots: no proof
    let mut twice = batch.clone();
    twice.inputs[1] = twice.inputs[0].clone();
    assert!(crate::prover::prove_migrations(&twice, &s).is_err());
    let mut roots = batch.clone();
    roots.inputs[2].witness.merkle_path[merkle::DEPTH - 1][0] ^= 1;
    assert!(crate::prover::prove_migrations(&roots, &s).is_err());
}

/// Every path and the SHA-512 and secp256k1 tables in one batch: past the laptop's memory.
#[test]
#[ignore]
fn a_mixed_batch_proves_and_verifies() {
    use pq_relation::kdf;
    let rounds = crate::pbkdf2::POLYSEED_ROUNDS;
    let mut inputs: Vec<_> = (0..5).map(|_| path0_input()).collect();
    inputs.push(scan_input(Scan { path: 1, scheme: kdf::LEDGER, aux: false, long: false, index: 3, sub: (0, 0), rounds }));
    inputs.push(scan_input(Scan { path: 2, scheme: kdf::TREZOR, aux: true, long: false, index: 77, sub: (1, 0), rounds }));
    inputs.push(scan_input(Scan { path: 2, scheme: kdf::CAKE, aux: false, long: true, index: 4, sub: (0, 0), rounds }));
    prove_batch_and_check("mixed batch", &batch_of(inputs));
}

/// The largest batch, 64 spend key migrations (PQM_BATCH sets fewer): run on a big machine.
#[test]
#[ignore]
fn a_full_batch_proves_and_verifies() {
    let n = std::env::var("PQM_BATCH").ok().and_then(|v| v.parse().ok()).unwrap_or(pq_relation::MAX_BATCH);
    // PQM_PATH=1: view key migrations, the most products a batch can ask for
    let view_key = std::env::var("PQM_PATH").as_deref() == Ok("1");
    let input = || {
        if view_key {
            let s = Scan { path: 1, scheme: pq_relation::kdf::LEDGER, aux: false, long: false, index: 1, sub: (0, 0), rounds: crate::pbkdf2::POLYSEED_ROUNDS };
            scan_input(s)
        } else {
            path0_input()
        }
    };
    let batch = batch_of((0..n).map(|_| input()).collect());
    prove_batch_and_check("full batch", &batch);
}

/// A real migration proof checked inside the BLAKE2s recursion circuit: the batch-STARK verifier with the BLAKE2s
/// transcript and BLAKE2s Merkle openings, siblings restored from the proof's pruned paths. A changed sibling fails.
/// Needs about 74 GB and 12 minutes on 32 threads: `cargo test --release -- --ignored a_migration_proof`.
#[test]
#[ignore = "needs about 74 GB of memory"]
fn a_migration_proof_verifies_in_a_recursion_circuit() {
    // PQM_MIGRATIONS=n: n migration proofs verified in one circuit (default 1)
    let n: usize = std::env::var("PQM_MIGRATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let input = path0_input();
    let s = crate::prover::Settings::default();
    let all: Vec<Vec<u8>> = (0..n).map(|_| crate::prover::prove(&input).unwrap()).collect();
    let opened: Vec<_> = all.iter().map(|bytes| crate::prover::open_proof(bytes, &s).unwrap()).collect();
    let lb = all[0][8] as usize;
    assert!(all.iter().all(|b| b[8] as usize == lb), "one blowup for every proof");
    let inner: Vec<Inner> = opened
        .iter()
        .map(|o| Inner { airs: &o.airs, proof: &o.proof, public_values: &o.public_values, common: &o.data.common, config: &o.config })
        .collect();
    fold_in_a_recursion_circuit(&format!("{n} migration proof(s) of {} bytes", all[0].len()), &inner, lb, s.queries_at(lb));
}

/// Polyseed segment proofs (PBKDF2 rounds, chained by BLAKE2s commitments) checked in one BLAKE2s recursion circuit:
/// PQM_SEGMENTS=n segments of PQM_PIECE rounds (default 1 of 500) from round 1, of the real 10,000. The folded proof's
/// statement binds every segment's rounds and commitments, so its verifier checks the chain on those alone.
#[test]
#[ignore = "needs tens of GB of memory"]
fn polyseed_segments_fold_in_a_recursion_circuit() {
    let env = |name: &str, default: usize| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let (n, piece) = (env("PQM_SEGMENTS", 1), env("PQM_PIECE", 500));
    let s = crate::prover::Settings::default();
    assert!(n * piece < s.polyseed_rounds, "the segments end before the last round");
    let job = crate::pbkdf2::Job { password: rand::rng().random(), salt: rand::rng().random() };
    let start = std::time::Instant::now();
    let mut all = vec![];
    let mut at: Option<(crate::pbkdf2::State, [u8; 32])> = None;
    for k in 0..n {
        let r_out: [u8; 32] = rand::rng().random();
        let (bytes, _, end) = crate::segment::prove(&job, 1 + k * piece, (k + 1) * piece, at, Some(r_out), &s).unwrap();
        all.push(bytes);
        at = Some((end, r_out));
    }
    let proved = start.elapsed();
    let opened: Vec<_> = all.iter().map(|bytes| crate::segment::open(bytes, &s).unwrap()).collect();
    for pair in opened.windows(2) {
        assert_eq!(pair[0].segment.c_out, pair[1].segment.c_in, "the segments chain");
    }
    for bytes in &all {
        crate::segment::verify(bytes, &s).unwrap();
    }
    let lb = all[0][4] as usize;
    assert!(all.iter().all(|b| b[4] as usize == lb), "one blowup for every segment");
    let inner: Vec<Inner> = opened
        .iter()
        .map(|o| Inner { airs: &o.airs, proof: &o.proof, public_values: &o.public_values, common: &o.data.common, config: &o.config })
        .collect();
    let bytes: usize = all.iter().map(Vec::len).sum();
    let what = format!("{n} segment proof(s) of {piece} rounds, {bytes} bytes in all (proved in {proved:?})");
    fold_in_a_recursion_circuit(&what, &inner, lb, s.queries_at(lb));
}

/// A Polyseed migration as the wallet makes it (segment proofs of PQM_PIECE rounds, default 1000, then the migration
/// proof with the last round) folded into one proof: the circuit checks every segment and the migration proof, and
/// its statement binds all their public values, so the folded proof stands for the whole bundle.
#[test]
#[ignore = "needs over 100 GB of memory"]
fn a_polyseed_migration_folds_with_its_segments() {
    use crate::segment::{prove_batch_in_segments, verify_with_segments};
    use pq_relation::kdf;
    let piece: usize = std::env::var("PQM_PIECE").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
    let input = scan_input(Scan { path: 2, scheme: kdf::POLYSEED, aux: false, long: false, index: 9, sub: (0, 3), rounds: crate::pbkdf2::POLYSEED_ROUNDS });
    let batch = pq_relation::MigrationBatch { inputs: vec![input], notes_hash: [0; 32] };
    let s = crate::segment::settings_for(&batch);
    let start = std::time::Instant::now();
    let (segs, proof) = prove_batch_in_segments(&batch, &s, piece).unwrap();
    let proved = start.elapsed();
    verify_with_segments(&proof, &segs, &s).unwrap();
    let opened: Vec<_> = segs.iter().map(|bytes| crate::segment::open(bytes, &s).unwrap()).collect();
    let migration = crate::prover::open_proof(&proof, &s).unwrap();
    let lb = proof[8] as usize;
    assert!(segs.iter().all(|b| b[4] as usize == lb), "one blowup for every proof");
    let mut inner: Vec<Inner> = opened
        .iter()
        .map(|o| Inner { airs: &o.airs, proof: &o.proof, public_values: &o.public_values, common: &o.data.common, config: &o.config })
        .collect();
    inner.push(Inner {
        airs: &migration.airs,
        proof: &migration.proof,
        public_values: &migration.public_values,
        common: &migration.data.common,
        config: &migration.config,
    });
    let bytes: usize = segs.iter().map(Vec::len).sum::<usize>() + proof.len();
    let what = format!(
        "a Polyseed migration: {} segment proof(s) of {piece} rounds and a migration proof of {} bytes, {bytes} bytes \
         in all (proved in {proved:?})",
        segs.len(),
        proof.len()
    );
    fold_in_a_recursion_circuit(&what, &inner, lb, s.queries_at(lb));
}

/// PQM_GPU=rebuild (with the gpu feature) makes the folded proof on the card, its BLAKE2s table rebuilt there from its
/// inputs whenever read; PQM_GPU=rebuild-check also has the CPU compute the card's quotients and compare. Set after the
/// proofs to fold are made: those stay on the CPU.
fn gpu_on() {
    #[cfg(feature = "gpu")]
    if let Ok(v) = std::env::var("PQM_GPU") {
        assert!(v == "rebuild" || v == "rebuild-check", "PQM_GPU is rebuild or rebuild-check");
        pq_gpu_prover::enable_rebuild_mode();
        p3_circuit_prover::batch_stark_prover::set_blake2s_bus_trace(pq_gpu_prover::rebuild_min_rows());
        pq_gpu_prover::check_device_quotients(v == "rebuild-check");
        println!("the folded proof through pq-gpu-prover, on the GPU: {}", pq_gpu_prover::is_gpu());
    }
}

fn gpu_report() {
    #[cfg(feature = "gpu")]
    if std::env::var("PQM_GPU").is_ok() {
        let [commits, declined, downloads, _, peak] = pq_gpu_prover::resident_stats();
        let (rebuilt, passes, seconds) = pq_gpu_prover::rebuild_stats();
        println!(
            "pq-gpu-prover: {commits} commits kept on the card ({declined} declined, {} matrices in host memory, peak \
             {:.1} GB on the card), {downloads} matrices copied back; {rebuilt} BLAKE2s tables rebuilt from inputs, \
             {passes} passes over them ({seconds:.2} s); {} quotients equal to the CPU's",
            pq_gpu_prover::host_backed_mats(),
            peak as f64 / 1e9,
            pq_gpu_prover::quotients_checked()
        );
    }
}

/// One inner proof for a recursion circuit, taken apart: a migration proof or a polyseed segment proof.
struct Inner<'a> {
    airs: &'a [crate::prover::MigrationAir],
    proof: &'a p3_batch_stark::BatchProof<crate::config::Config>,
    public_values: &'a [Vec<F>],
    common: &'a p3_batch_stark::CommonData<crate::config::Config>,
    config: &'a crate::config::Config,
}

/// Verifies `inner` (all at blowup 2^`lb` with `queries` queries) in one BLAKE2s recursion circuit and runs it; a
/// changed sibling fails. The circuit's statement is a BLAKE2s digest of every proof's public values, table by table,
/// then its preprocessed commitment. PQM_PROVE_OUTER=1 also proves the run and checks that proof against the digest.
fn fold_in_a_recursion_circuit(what: &str, inner: &[Inner], lb: usize, queries: usize) {
    use p3_circuit::ops::{bytes_to_limbs, ByteHash, NpoTypeId, DIGEST_LIMBS};
    use p3_circuit::CircuitBuilder;
    use p3_lookup::logup::LogUpGadget;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_recursion::pcs::fri::{
        ByteCapTargets, FriVerifierParams, HidingFriProofTargets, InputProofTargets, RecByteHidingMmcs,
        RecExtensionValMmcs, Witness,
    };
    use p3_recursion::pcs::restore_hiding_fri_query_paths_with;
    use p3_recursion::{
        merge_hiding_random_openings, observe_opened_values, replay_batch_stark_transcript,
        verify_batch_circuit_with_challenger, BatchStarkVerifierInputsBuilder, Blake2sFieldChallenger,
        OpeningTranscript, Poseidon2Config,
    };
    use rand::SeedableRng;

    use crate::config::{fri_parameters, mmcs, Challenge as EF, Compress, Config, FieldHash, SALT_ELEMS};

    type RecVal = RecByteHidingMmcs<F, SALT_ELEMS, FieldHash, Compress, rand::rngs::StdRng>;
    type InnerFri =
        HidingFriProofTargets<F, EF, RecExtensionValMmcs<F, EF, 32, RecVal>, InputProofTargets<F, EF, RecVal>, Witness<F>>;

    let fri = fri_parameters(queries, lb, mmcs(rand::rngs::StdRng::seed_from_u64(0)));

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
    let lookup_gadget = LogUpGadget::new();
    let mut all_inputs = Vec::new();
    for o in inner {
        let counts: Vec<usize> = o.public_values.iter().map(Vec::len).collect();
        let inputs = BatchStarkVerifierInputsBuilder::<Config, ByteCapTargets<F>, InnerFri>::allocate(
            &mut b,
            o.proof,
            o.common,
            &counts,
        )
        .unwrap();
        let challenger = Blake2sFieldChallenger::new::<F, EF>(&mut b).unwrap();
        let op_ids = verify_batch_circuit_with_challenger(
            o.config,
            o.airs,
            &mut b,
            &inputs.proof_targets,
            &inputs.air_public_targets,
            &params,
            &inputs.common_data,
            &lookup_gadget,
            challenger,
        )
        .unwrap();
        assert!(op_ids.is_empty());
        all_inputs.push(inputs);
    }
    // the statement: a BLAKE2s digest of each proof's public values, table by table, then its preprocessed commitment,
    // so the outer proof's verifier checks which migrations it covers and that each was proved in the migration relation
    let mut message: Vec<p3_circuit::ExprId> = Vec::new();
    let mut values: Vec<F> = Vec::new();
    for (o, inputs) in inner.iter().zip(&all_inputs) {
        message.extend(inputs.air_public_targets.iter().flatten());
        values.extend(o.public_values.iter().flatten());
        let commitment = inputs.common_data.preprocessed_commitment().expect("the migration tables have preprocessed columns");
        message.extend(p3_recursion::ObservableCommitment::to_observation_targets(commitment));
        values.extend(
            <p3_recursion::CommonDataTargets<Config, ByteCapTargets<F>> as p3_recursion::Recursive<EF>>::get_values(
                o.common,
            )
            .into_iter()
            .map(|v| <EF as p3_field::BasedVectorSpace<F>>::as_basis_coefficients_slice(&v)[0]),
        );
    }
    let digest = b.byte_hash_field_elements::<F>(ByteHash::Blake2s, &message).unwrap();
    let exports: Vec<_> = digest.iter().map(|&t| p3_circuit::StatementExport::Base(t)).collect();
    let schema = b.set_statement_exports::<F>(&exports).unwrap();
    let statement: Vec<F> = {
        use p3_symmetric::CryptographicHasher;
        FieldHash::new(crate::config::Blake2sHash)
            .hash_iter(values.iter().copied())
            .chunks(2)
            .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
            .collect()
    };
    // PQM_PROFILE=1 with --features p3-recursion/profiling: circuit ops by scope
    if std::env::var("PQM_PROFILE").is_ok() {
        let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new("info")).try_init();
        b.profile();
        return;
    }
    let circuit = b.build().unwrap();
    let built = start.elapsed();

    // each proof's private inputs (its advice, then its siblings) in the order the circuit allocated them
    let tree = MerkleTreeMmcs::<F, u8, FieldHash, Compress, 2, 32>::new(
        FieldHash::new(crate::config::Blake2sHash),
        Compress::new(crate::config::Blake2sHash),
        0,
    );
    let mut public = Vec::new();
    let mut private = Vec::new();
    let mut advice = 0;
    let mut siblings = 0;
    for (k, (o, inputs)) in inner.iter().zip(&all_inputs).enumerate() {
        let common = o.common;
        let (pub_k, priv_k) = inputs.pack_values(o.public_values, o.proof, common);
        public.extend(pub_k);
        private.extend(priv_k);
        if k == 0 {
            advice = private.len();
        }
        // the siblings: replay the native transcript, then restore every query's paths from the pruned proof
        let OpeningTranscript { mut challenger, mut commitments_with_opening_points } =
            replay_batch_stark_transcript(o.airs, o.config, o.proof, o.public_values, common, &lookup_gadget)
                .expect("the transcript replays")
                .0;
        merge_hiding_random_openings::<Config>(&mut commitments_with_opening_points, &o.proof.opening_proof.0)
            .expect("the random openings match");
        observe_opened_values::<Config>(&mut challenger, &commitments_with_opening_points, fri.batch_proof_of_work_bits);
        let claims: Vec<_> = commitments_with_opening_points.iter().cloned().map(Into::into).collect();
        let paths = restore_hiding_fri_query_paths_with(
            &fri,
            &mmcs(rand::rngs::StdRng::seed_from_u64(1)),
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
    let traces = run(&private).expect("the migration proof verifies in the circuit");
    let ran = start.elapsed();
    let compressions = traces.non_primitive_traces.get(&NpoTypeId::blake2s_compress()).map_or(0, |t| t.rows());
    println!(
        "{what}, {} tables in all, {queries} queries at blowup 2^{lb}: circuit built in {built:?}, ran in {ran:?}; \
         {siblings} sibling digests, {compressions} BLAKE2s compressions",
        inner.iter().map(|o| o.airs.len()).sum::<usize>()
    );
    for (name, t) in traces.non_primitive_traces.iter() {
        println!("  table {name:?}: {} rows", t.rows());
    }

    let exported = traces
        .non_primitive_trace::<p3_circuit::ops::StatementTrace<F>>(&NpoTypeId::statement())
        .expect("the circuit exports a statement");
    assert_eq!(exported.values, statement, "the circuit's statement is the host's digest");
    let mut bad = private.clone();
    bad[advice] += EF::ONE;
    assert!(run(&bad).is_err(), "a changed sibling verified");

    // PQM_PROVE_OUTER=1: prove the circuit's run too, and check that proof
    if std::env::var("PQM_PROVE_OUTER").is_ok() {
        use p3_circuit_prover::batch_stark_prover::{
            recompose_air_builders, BatchStarkProver, Blake2sCompressAirBuilder, Blake2sCompressPreprocessor,
            Blake2sCompressProver,
        };
        use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
        use p3_circuit_prover::{
            config, ConstraintProfile, RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver,
        };
        // PQM_OUTER=blake2s: the outer proof in this crate's own configuration (BLAKE2s, degree 8, 128 bits, not hiding);
        // otherwise Plonky3's KoalaBear benchmark configuration (Poseidon2, degree 4, not 128 bits proven)
        // the outer tables' padded heights ("table_rows")
        let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new("table_rows=info")).try_init();
        macro_rules! prove_outer {
            ($name:expr, $ty:ty, $cfg:expr) => {{
                let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
                    Box::new(Blake2sCompressPreprocessor),
                    Box::new(RecomposePreprocessor::new(true)),
                    Box::new(StatementPreprocessor::new(schema.clone())),
                ];
                // in the order the table provers are registered
                let mut air_builders: Vec<Box<dyn NpoAirBuilder<$ty, 8>>> =
                    vec![Box::new(Blake2sCompressAirBuilder::<8>)];
                air_builders.extend(recompose_air_builders(1, true));
                air_builders.push(Box::new(StatementAirBuilder::<8>::new(schema.clone())));
                println!(
                    "circuit tables: witness {}, const {}, public {}, alu {} rows",
                    traces.witness_trace.index.len(),
                    traces.const_trace.values.len(),
                    traces.public_trace.values.len(),
                    traces.alu_trace.values.len()
                );
                // PQM_ALU_LANES / PQM_PUBLIC_LANES: operations packed in one row of those tables; 14 keeps a migration
        // circuit's 13.9M ALU operations under 2^20 rows
                let lanes = |name: &str, default: usize| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
                // the statement table has one row; FRI needs more than 2^log_final_poly_len
                let packing = p3_circuit_prover::TablePacking::new(lanes("PQM_PUBLIC_LANES", 8), lanes("PQM_ALU_LANES", 14))
                    // PQM_HORNER: steps of a sum chain in one row. Chains fill only the first lane, and a migration
                    // proof's are long (its tables are wide): at 2 they alone keep the ALU table at 2^20 rows
                    .with_horner_pack_k(lanes("PQM_HORNER", 2))
                    .with_npo_min_height(NpoTypeId::statement(), 32);
                let mut prover = BatchStarkProver::new($cfg).with_table_packing(packing);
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
                    "outer proof ({}): prepared in {prepared_in:?}, proved in {proved_in:?}, checked in {checked_in:?}, \
                     {size} bytes; statement {} values",
                    $name,
                    statement.len()
                );
            }};
        }
        if std::env::var("PQM_OUTER").as_deref() == Ok("blake2s") {
            gpu_on();
            prove_outer!("blake2s", crate::config::OuterConfig, crate::config::outer_config());
            gpu_report();
        } else {
            prove_outer!("koala_bear benchmark", config::KoalaBearConfig, config::koala_bear());
        }
    }
}
