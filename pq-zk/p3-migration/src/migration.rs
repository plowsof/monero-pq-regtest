//! The migration table: one row a migration, checking the relation's equations against the other tables through
//! their buses.
//!
//! 1. membership: the row sends its leaf content to the leaf hash, and (leaf, root) to the Merkle table, the root
//!    being the public legacy root.
//! 2. ownership: x G from the scalar multiplication table, compressed, is the leaf's owner commitment.
//! 3. key image: P = hash_to_point(Keccak(owner commitment)), and (8 x) P compressed is the public key image.
//!    (8 x) P = x (8 P), the Hp of crypto-ops; 8 x fits 256 bits because x < 2^253.
//! 4. amount: the open amount if the leaf has one, else z G + a H compressed is the leaf's amount commitment.
//! 5-10. paths 1 and 2: see `scan`.
//! 11. the new output's amount commitment is H(AMOUNT; r, a), through the BLAKE2s table.
//!
//! Rows 0 to n - 1 are the batch's n migrations, the rest copies of the last with the flag off. The public values
//! are the relation's `BatchPublic` bytes, one byte each. The verifier makes periodic columns from them, one a
//! statement byte, so row i must carry statement i, and one that is 1 on the first n rows.

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts};
use crate::ed::{self, Eval, Fe, Ops, Point, Witness};
use crate::field25519::LIMBS;
use crate::scan::{self, Hints, Msg, RowIn};
use crate::{blake, keccak, leaf, merkle, pbkdf2, sha256, sha512, smul};

/// The point H of the amount commitments.
pub const H_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea, 0x6c, 0x72, 0x51,
    0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];
pub const TAG_AMOUNT: u32 = 3;

// leaf content offsets (after "pq_leaf")
const OWNER: usize = 0;
const FLAGS: usize = 32;
const AMOUNT_C: usize = 33;
const OPEN_AMOUNT: usize = 65;

// explicit columns
const ACTIVE: usize = 0;
const CONTENT: usize = ACTIVE + 1;
const LEAF_D: usize = CONTENT + leaf::CONTENT;
const X: usize = LEAF_D + 32;
const S8: usize = X + 32;
const S8_CARRY: usize = S8 + 32;
const AMOUNT: usize = S8_CARRY + 32;
const MASK: usize = AMOUNT + 8;
const RPQ: usize = MASK + 32;
const KI_D: usize = RPQ + 32;
const OUT_G: usize = KI_D + 32;
const OUT_KI: usize = OUT_G + 4 * LIMBS;
const OUT_AH: usize = OUT_KI + 4 * LIMBS;
const OUT_ZG: usize = OUT_AH + 4 * LIMBS;
const FLAG_BITS: usize = OUT_ZG + 4 * LIMBS;
const PUB: usize = FLAG_BITS + 6;
const OPS: usize = PUB + PUBLIC_VALUES;

/// A row's statement: legacy root, key image, PQ owner commitment, PQ amount commitment (32 bytes each), path.
pub const PUBLIC_VALUES: usize = 4 * 32 + 1;
/// Rows of the table: room for the largest batch.
pub const ROWS: usize = 256;
const _: () = assert!(pq_relation::MAX_BATCH <= ROWS);
const PV_ROOT: usize = 0;
const PV_KI: usize = 32;
const PV_AMOUNT: usize = 96;
const PV_PATH: usize = 128;

struct Checked<T> {
    enc_g: Fe<T>,
    ax: Fe<T>,
    ay: Fe<T>,
    kt: Fe<T>,
    enc_ki: Fe<T>,
    enc_c: Fe<T>,
    msgs: Vec<Msg<T>>,
}

fn point<T: Clone>(v: &[T]) -> Point<T> {
    Point { x: v[..LIMBS].to_vec(), y: v[LIMBS..2 * LIMBS].to_vec(), z: v[2 * LIMBS..3 * LIMBS].to_vec(), t: v[3 * LIMBS..].to_vec() }
}

/// The field work of a row, the same for the trace and the AIR.
#[allow(clippy::too_many_arguments)]
fn row_ops<O: Ops>(
    o: &mut O,
    ki_d: &Fe<O::T>,
    out_g: &Point<O::T>,
    out_ki: &Point<O::T>,
    out_ah: &Point<O::T>,
    out_zg: &Point<O::T>,
    rin: &RowIn<O::T>,
    hints: Option<&Hints>,
) -> Checked<O::T> {
    let enc_g = ed::compress(o, out_g);
    let (ax, ay) = ed::hash_to_point(o, ki_d);
    let axy = o.mul(&ax, &ay);
    let k = o.konst(&ed::fe(&(BigUint::from(2u8) * ed::d())));
    let kt = o.mul(&axy, &k);
    let enc_ki = ed::compress(o, out_ki);
    let c = ed::add_full(o, out_ah, out_zg);
    let enc_c = ed::compress(o, &c);
    let msgs = scan::scan_ops(o, rin, hints);
    Checked { enc_g, ax, ay, kt, enc_ki, enc_c, msgs }
}

/// Columns the field work takes.
pub fn ops_width() -> usize {
    let mut scratch = ByteCounts::default();
    let mut buf = vec![p3_koala_bear::KoalaBear::ZERO; 100_000];
    let mut jobs = vec![];
    let mut o = Witness { row: &mut buf, pos: 0, counts: &mut scratch, muls: Some(&mut jobs) };
    let id = ed::identity();
    let mut d = vec![0i64; 32];
    d[0] = 1;
    let z = |n: usize| vec![0i64; n];
    let rin = RowIn { active: 0, path: 0, content: z(leaf::CONTENT), flags: z(6), x: z(32), mask: z(32), amount: z(8) };
    row_ops(&mut o, &d, &id, &id, &id, &id, &rin, Some(&Hints::default()));
    o.pos
}

#[derive(Clone, Debug)]
pub struct MigrationTable {
    width: usize,
    /// the public values: `BatchPublic` bytes
    public: Vec<u8>,
    /// each row's statement bytes, then 1 for an active row
    periodic: Vec<Vec<u8>>,
}

/// A row's statement bytes, as the `PUB` columns hold them.
pub fn statement_bytes(p: &pq_relation::PublicValues) -> Vec<u8> {
    [&p.legacy_root[..], &p.statement_key_image[..], &p.pq_owner_commitment[..], &p.pq_amount_commitment[..], &[p.path][..]].concat()
}

impl MigrationTable {
    pub fn new(public: &pq_relation::BatchPublic) -> Self {
        let n = public.items.len();
        let rows: Vec<Vec<u8>> = (0..ROWS).map(|r| statement_bytes(&public.items[r.min(n - 1)])).collect();
        let mut periodic: Vec<Vec<u8>> = (0..PUBLIC_VALUES).map(|i| rows.iter().map(|b| b[i]).collect()).collect();
        periodic.push((0..ROWS).map(|r| (r < n) as u8).collect());
        Self { width: OPS + ops_width(), public: public.to_bytes(), periodic }
    }
}

impl<F: Field> BaseAir<F> for MigrationTable {
    fn width(&self) -> usize {
        self.width
    }
    fn num_public_values(&self) -> usize {
        self.public.len()
    }
    /// no constraint reads the next row
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        std::borrow::Cow::Owned(self.periodic.iter().map(|c| c.iter().map(|&v| F::from_u8(v)).collect()).collect())
    }
}

fn g_base() -> [Vec<i64>; 3] {
    let (gx, gy) = ed::generator();
    let b = ed::base(&gx, &gy);
    [b.x, b.y, b.kt]
}

fn h_base() -> [Vec<i64>; 3] {
    let (hx, hy) = ed::decompress(&H_BYTES).expect("H is a point");
    let b = ed::base(&hx, &hy);
    [b.x, b.y, b.kt]
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for MigrationTable where AB::F: Field {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let x = |i: usize| -> AB::Expr { row[i].into() };
        let e = |r: core::ops::Range<usize>| -> Vec<AB::Expr> { row[r].iter().map(|&v| v.into()).collect() };
        let k = |v: i64| AB::Expr::from_i64(v);

        // the first n rows are the migrations, each with its public statement
        let active = x(ACTIVE);
        builder.assert_eq(active.clone(), per[PUBLIC_VALUES].clone());
        for i in 0..PUBLIC_VALUES {
            builder.assert_eq(row[PUB + i], per[i].clone());
        }

        // bytes
        let mut sent = e(CONTENT..LEAF_D);
        sent.extend(e(X..KI_D));
        sent.push(x(X + 31) * k(8)); // x < 2^253
        bytes::send(builder, &sent);

        // 8 x, byte by byte
        for i in 0..32 {
            let mut lhs = x(S8 + i) + x(S8_CARRY + i) * k(256);
            let rhs = x(X + i) * k(8) + if i > 0 { x(S8_CARRY + i - 1) } else { k(0) };
            if i == 31 {
                builder.assert_zero(x(S8_CARRY + i));
                lhs = x(S8 + i);
            }
            builder.assert_eq(lhs, rhs);
        }

        // leaf flags: amount commitment valid (bit 0), open amount valid (bit 1)
        let bits = e(FLAG_BITS..PUB);
        for b in &bits {
            builder.assert_bool(b.clone());
        }
        let flags = bits.iter().enumerate().fold(k(0), |acc, (i, b)| acc + b.clone() * k(1 << i));
        builder.assert_eq(x(CONTENT + FLAGS), flags);
        let (commit_valid, open) = (bits[0].clone(), bits[1].clone());

        let ki_d = e(KI_D..OUT_G);
        let (out_g, out_ki, out_ah, out_zg) =
            (point(&e(OUT_G..OUT_KI)), point(&e(OUT_KI..OUT_AH)), point(&e(OUT_AH..OUT_ZG)), point(&e(OUT_ZG..FLAG_BITS)));
        let rin = RowIn {
            active: active.clone(),
            path: x(PUB + PV_PATH),
            content: e(CONTENT..LEAF_D),
            flags: bits.clone(),
            x: e(X..S8),
            mask: e(MASK..RPQ),
            amount: e(AMOUNT..MASK),
        };
        let c = {
            let mut o = Eval { builder: &mut *builder, cols: &row[OPS..], pos: 0, mul_gate: Some(active.clone()) };
            row_ops(&mut o, &ki_d, &out_g, &out_ki, &out_ah, &out_zg, &rin, None)
        };
        // the row asks the Keccak and scalar multiplication tables (they send), and sends to the XOR table
        for m in c.msgs {
            let count = if m.bus == crate::bytes::XOR_BUS { m.gate } else { -m.gate };
            builder.push_interaction(m.bus, m.fields, Count::bounded(count, 1));
        }

        // 2. ownership, 3. key image
        for i in 0..32 {
            builder.assert_eq(c.enc_g[i].clone(), x(CONTENT + OWNER + i));
            builder.assert_eq(c.enc_ki[i].clone(), x(PUB + PV_KI + i));
        }
        // 4. amount
        let not_open = k(1) - open.clone();
        for i in 0..8 {
            builder.assert_zero(open.clone() * (x(AMOUNT + i) - x(CONTENT + OPEN_AMOUNT + i)));
        }
        for i in 0..32 {
            builder.assert_zero(not_open.clone() * (c.enc_c[i].clone() - x(CONTENT + AMOUNT_C + i)));
        }
        builder.assert_zero(not_open.clone() * (k(1) - commit_valid));

        // the other tables
        let neg = Count::bounded(-active.clone(), 1);
        let leaf_msg: Vec<AB::Expr> = e(CONTENT..LEAF_D).into_iter().chain(e(LEAF_D..X)).collect();
        builder.push_interaction(leaf::BUS, leaf_msg, neg.clone());
        let merkle_msg: Vec<AB::Expr> = e(LEAF_D..X).into_iter().chain(e(PUB + PV_ROOT..PUB + PV_ROOT + 32)).collect();
        builder.push_interaction(merkle::BUS, merkle_msg, neg.clone());

        let mut block: Vec<AB::Expr> = e(CONTENT + OWNER..CONTENT + OWNER + 32);
        let pad = keccak::pad(&[0u8; 32]);
        block.extend(pad[32..].iter().map(|&b| AB::Expr::from_u8(b)));
        block.extend(ki_d.iter().cloned());
        builder.push_interaction(keccak::BUS, block, neg.clone());

        let konst = |v: &[Vec<i64>; 3]| -> Vec<AB::Expr> { v.iter().flatten().map(|&l| k(l)).collect() };
        let pt = |p: &Point<AB::Expr>| -> Vec<AB::Expr> { [p.x.clone(), p.y.clone(), p.z.clone(), p.t.clone()].concat() };
        let smul = |scalar: Vec<AB::Expr>, base: Vec<AB::Expr>, out: Vec<AB::Expr>| -> Vec<AB::Expr> { [scalar, base, out].concat() };
        builder.push_interaction(smul::BUS, smul(e(X..S8), konst(&g_base()), pt(&out_g)), neg.clone());
        builder.push_interaction(smul::BUS, smul(e(S8..S8_CARRY), [c.ax, c.ay, c.kt].concat(), pt(&out_ki)), neg.clone());
        let amount_scalar: Vec<AB::Expr> = e(AMOUNT..MASK).into_iter().chain((8..32).map(|_| k(0))).collect();
        let neg_commit = Count::bounded(-(active.clone() * not_open), 1);
        builder.push_interaction(smul::BUS, smul(amount_scalar, konst(&h_base()), pt(&out_ah)), neg_commit.clone());
        builder.push_interaction(smul::BUS, smul(e(MASK..RPQ), konst(&g_base()), pt(&out_zg)), neg_commit);

        // 11. H(AMOUNT; r, a) = the public PQ amount commitment, words as 16-bit halves
        let half = |b: &[AB::Expr]| b[0].clone() + b[1].clone() * k(256);
        let halves = |v: &[AB::Expr]| -> Vec<AB::Expr> { v.chunks(2).map(half).collect() };
        let amount = e(AMOUNT..MASK);
        let mut msg = vec![k(TAG_AMOUNT as i64), k(0)];
        msg.extend(halves(&amount));
        msg.extend([k(0), k(0)]);
        msg.extend(halves(&e(RPQ..KI_D)));
        msg.extend((0..16).map(|_| k(0)));
        msg.extend(halves(&e(PUB + PV_AMOUNT..PUB + PV_AMOUNT + 32)));
        builder.push_interaction(blake::BUS, msg, neg);
    }
}

/// Everything a proof of a batch needs from the other tables, made from the relation's inputs.
pub struct Requests {
    pub leaves: Vec<[u8; leaf::CONTENT]>,
    pub paths: Vec<merkle::Path>,
    pub blocks: Vec<[u8; keccak::RATE]>,
    pub smul: Vec<smul::Job>,
    pub blake: Vec<blake::Job>,
    pub xors: Vec<(u8, u8)>,
    pub sha: Vec<sha256::Job>,
    pub sha512: Vec<sha512::Job>,
    pub secp: Vec<[u8; 32]>,
    pub pbkdf2: Option<pbkdf2::Job>,
    pub muls: Vec<crate::fieldmul::Job>,
}

fn reduce(b: &[u8; 32]) -> [u8; 32] {
    let l = crate::field25519::L.big();
    crate::field25519::to_bytes(&(BigUint::from_bytes_le(b) % l))
}

/// One migration's values, the same on its row and on the inactive copies of it.
struct Prep {
    hints: Hints,
    content: [u8; leaf::CONTENT],
    leaf_d: [u8; 32],
    root: [u8; 32],
    x: [u8; 32],
    s8: [u8; 32],
    owner: [u8; 32],
    block: [u8; keccak::RATE],
    ki_d: [u8; 32],
    open: bool,
    amount: [u8; 8],
    jobs: Vec<smul::Job>,
    outs: Vec<Point<i64>>,
    bjob: blake::Job,
    public: pq_relation::PublicValues,
}

fn prep<F: Field>(input: &pq_relation::Input, polyseed_rounds: usize) -> Result<Prep, String> {
    let st = &input.statement;
    let w = &input.witness;
    let hints = hints::<F>(input, polyseed_rounds)?;
    let lb = pq_relation::leaf_bytes(&w.output);
    let content: [u8; leaf::CONTENT] = lb[7..].try_into().map_err(|_| "leaf size")?;
    let leaf_d = pq_relation::leaf_hash(&w.output);
    let root = pq_relation::merkle_root_from_path(leaf_d, w.leaf_index, &w.merkle_path).ok_or("bad merkle path")?;
    let x = reduce(&w.output_secret_key);
    let s8 = crate::field25519::to_bytes::<32>(&(BigUint::from_bytes_le(&x) * BigUint::from(8u8)));
    let owner = w.output.owner_commitment;
    let block = keccak::pad(&owner);
    let (_, ki_d) = keccak::hash_block(&block);
    let open = w.output.open_amount_valid;
    let amount = w.amount.to_le_bytes();

    // P = hash_to_point(Keccak(owner)), as the row computes it
    let (px, py) = {
        let mut scratch = ByteCounts::default();
        let mut buf = vec![F::ZERO; 100_000];
        let mut o = Witness { row: &mut buf, pos: 0, counts: &mut scratch, muls: None };
        let (ax, ay) = ed::hash_to_point(&mut o, &ki_d.map(|b| b as i64).to_vec());
        let big = |v: &Fe<i64>| crate::field25519::value(v).to_biguint().unwrap() % crate::field25519::modulus();
        (big(&ax), big(&ay))
    };
    let (gx, gy) = ed::generator();
    let (hx, hy) = ed::decompress(&H_BYTES).unwrap();
    let mut amount_scalar = [0u8; 32];
    amount_scalar[..8].copy_from_slice(&amount);
    let jobs = vec![
        smul::Job { scalar: x, x: gx.clone(), y: gy.clone(), active: true },
        smul::Job { scalar: s8, x: px, y: py, active: true },
        smul::Job { scalar: amount_scalar, x: hx, y: hy, active: !open },
        smul::Job { scalar: w.amount_mask, x: gx, y: gy, active: !open },
    ];
    // the points, as the scalar multiplication table's last rows hold them
    let outs: Vec<Point<i64>> = jobs
        .iter()
        .map(|j| {
            if j.active && crate::fixedmul::base_index(j).is_some() {
                crate::fixedmul::trace::<F>(&[j.clone()], 0, &mut vec![]).1.remove(0)
            } else if j.active {
                let mut scratch = ByteCounts::default();
                smul::trace::<F>(&[j.clone()], &mut scratch, &mut vec![]).1.remove(0)
            } else {
                ed::identity()
            }
        })
        .collect();
    let words = |b: &[u8; 32]| -> [u32; 8] { core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())) };
    let bjob = blake::Job { tag: TAG_AMOUNT, c: [w.amount as u32, (w.amount >> 32) as u32, 0], a: words(&w.pq_amount_randomness), b: [0; 8] };
    let public = pq_relation::PublicValues {
        legacy_root: root,
        statement_key_image: st.legacy_key_image,
        pq_owner_commitment: st.pq_owner_commitment,
        pq_amount_commitment: st.pq_amount_commitment,
        path: st.path,
    };
    Ok(Prep { hints, content, leaf_d, root, x, s8, owner, block, ki_d, open, amount, jobs, outs, bjob, public })
}

/// The table's trace (`ROWS` rows, the first n the batch's migrations), the batch's public values, and what it asks
/// of the others.
pub fn trace<F: Field>(batch: &pq_relation::MigrationBatch, polyseed_rounds: usize, counts: &mut ByteCounts) -> Result<(MigrationTable, RowMajorMatrix<F>, pq_relation::BatchPublic, Requests), String> {
    let n = batch.inputs.len();
    if n == 0 || n > pq_relation::MAX_BATCH {
        return Err("a batch has 1 to 64 migrations".into());
    }
    let preps = batch.inputs.iter().map(|i| prep::<F>(i, polyseed_rounds)).collect::<Result<Vec<_>, _>>()?;
    for (i, p) in preps.iter().enumerate() {
        if p.root != preps[0].root {
            return Err("the migrations of a batch use one legacy root".into());
        }
        if preps[..i].iter().any(|q| q.public.statement_key_image == p.public.statement_key_image) {
            return Err("a key image twice in one batch".into());
        }
    }
    let public = pq_relation::BatchPublic { legacy_root: preps[0].root, notes_hash: batch.notes_hash, items: preps.iter().map(|p| p.public.clone()).collect() };
    let table = MigrationTable::new(&public);
    let width = table.width;

    let mut req = Requests {
        leaves: preps.iter().map(|p| p.content).collect(),
        paths: batch.inputs.iter().zip(&preps).map(|(i, p)| merkle::Path { leaf: p.leaf_d, index: i.witness.leaf_index, siblings: i.witness.merkle_path.clone() }).collect(),
        blocks: preps.iter().map(|p| p.block).collect(),
        smul: preps.iter().flat_map(|p| p.jobs.clone()).collect(),
        blake: preps.iter().map(|p| p.bjob).collect(),
        xors: vec![],
        sha: vec![],
        sha512: vec![],
        secp: vec![],
        pbkdf2: None,
        muls: vec![],
    };
    let mut v = F::zero_vec(ROWS * width);
    for (r, row) in v.chunks_mut(width).enumerate() {
        // inactive rows: a valid dummy row, the last migration's values with the flag off
        let active = r < n;
        let p = &preps[r.min(n - 1)];
        let w = &batch.inputs[r.min(n - 1)].witness;
        let st = &batch.inputs[r.min(n - 1)].statement;
        let set = |row: &mut [F], at: usize, b: &[u8]| b.iter().enumerate().for_each(|(i, &x)| row[at + i] = F::from_u8(x));
        let setl = |row: &mut [F], at: usize, l: &[i64]| l.iter().enumerate().for_each(|(i, &x)| row[at + i] = F::from_i64(x));
        row[ACTIVE] = F::from_bool(active);
        set(row, CONTENT, &p.content);
        set(row, LEAF_D, &p.leaf_d);
        set(row, X, &p.x);
        set(row, S8, &p.s8);
        let mut carries = [0u8; 32];
        let mut carry = 0u32;
        for i in 0..32 {
            let t = 8 * p.x[i] as u32 + carry;
            carry = t >> 8;
            carries[i] = carry as u8;
        }
        set(row, S8_CARRY, &carries);
        set(row, AMOUNT, &p.amount);
        set(row, MASK, &w.amount_mask);
        set(row, RPQ, &w.pq_amount_randomness);
        set(row, KI_D, &p.ki_d);
        for (at, q) in [(OUT_G, &p.outs[0]), (OUT_KI, &p.outs[1]), (OUT_AH, &p.outs[2]), (OUT_ZG, &p.outs[3])] {
            setl(row, at, &[q.x.clone(), q.y.clone(), q.z.clone(), q.t.clone()].concat());
        }
        for i in 0..6 {
            row[FLAG_BITS + i] = F::from_u8((p.content[FLAGS] >> i) & 1);
        }
        set(row, PUB, &statement_bytes(&p.public));
        let mut sent: Vec<u8> = p.content.to_vec();
        sent.extend_from_slice(&p.x);
        sent.extend_from_slice(&p.s8);
        sent.extend_from_slice(&carries);
        sent.extend_from_slice(&p.amount);
        sent.extend_from_slice(&w.amount_mask);
        sent.extend_from_slice(&w.pq_amount_randomness);
        sent.push(8 * p.x[31]);
        counts.add(&sent);
        let ki_l = p.ki_d.map(|b| b as i64).to_vec();
        let l = |b: &[u8]| b.iter().map(|&v| v as i64).collect::<Vec<i64>>();
        let rin = RowIn {
            active: active as i64,
            path: st.path as i64,
            content: l(&p.content),
            flags: (0..6).map(|i| ((p.content[FLAGS] >> i) & 1) as i64).collect(),
            x: l(&p.x),
            mask: l(&w.amount_mask),
            amount: l(&p.amount),
        };
        // an inactive row's products are not asked for
        let mut unasked = vec![];
        let muls = if active { &mut req.muls } else { &mut unasked };
        let mut o = Witness { row: &mut row[OPS..], pos: 0, counts, muls: Some(muls) };
        let c = row_ops(&mut o, &ki_l, &p.outs[0], &p.outs[1], &p.outs[2], &p.outs[3], &rin, Some(&p.hints));
        if !active {
            continue;
        }
        for m in c.msgs.iter().filter(|m| m.gate == 1) {
            let f = &m.fields;
            match m.bus {
                keccak::BUS => req.blocks.push(f[..keccak::RATE].iter().map(|&v| v as u8).collect::<Vec<u8>>().try_into().unwrap()),
                crate::bytes::XOR_BUS => req.xors.push((f[0] as u8, f[1] as u8)),
                smul::BUS => {
                    let big = |v: &[i64]| crate::field25519::value(v).to_biguint().unwrap() % crate::field25519::modulus();
                    let scalar: [u8; 32] = f[..32].iter().map(|&v| v as u8).collect::<Vec<u8>>().try_into().unwrap();
                    req.smul.push(smul::Job { scalar, x: big(&f[32..64]), y: big(&f[64..96]), active: true });
                }
                sha256::BUS => {
                    let w = |i: usize| (f[2 * i] + (f[2 * i + 1] << 16)) as u32;
                    req.sha.push(sha256::Job { h: core::array::from_fn(w), m: core::array::from_fn(|i| w(8 + i)) });
                }
                crate::secp::BUS => {
                    req.secp.push(f[..32].iter().map(|&v| v as u8).collect::<Vec<u8>>().try_into().unwrap());
                }
                sha512::BUS => {
                    let w = |i: usize| (0..4).fold(0u64, |acc, j| acc | ((f[4 * i + j] as u64) << (16 * j)));
                    req.sha512.push(sha512::Job { h: core::array::from_fn(w), m: core::array::from_fn(|i| w(8 + i)) });
                }
                pbkdf2::BUS => {
                    if req.pbkdf2.is_some() {
                        return Err("one polyseed migration a batch: its PBKDF2 fills the tables".into());
                    }
                    req.pbkdf2 = Some(pbkdf2::Job { password: p.hints.seed[..32].try_into().unwrap(), salt: p.hints.seed[32..64].try_into().unwrap() })
                }
                b => return Err(format!("unexpected bus {b}")),
            }
        }
        let bytes_of = |f: &Fe<i64>| f.iter().map(|&v| v as u8).collect::<Vec<u8>>();
        if bytes_of(&c.enc_g) != p.owner {
            return Err("x G is not the owner commitment".into());
        }
        if bytes_of(&c.enc_ki) != st.legacy_key_image {
            return Err("the key image does not match".into());
        }
        if !p.open && bytes_of(&c.enc_c) != w.output.amount_commitment {
            return Err("the amount commitment does not open".into());
        }
    }
    Ok((table, RowMajorMatrix::new(v, width), public, req))
}

/// What paths 1 and 2 need beyond the row's columns.
fn hints<F: Field>(input: &pq_relation::Input, polyseed_rounds: usize) -> Result<Hints, String> {
    let st = &input.statement;
    let w = &input.witness;
    let l = &w.output;
    let mut h = Hints::default();
    if st.path == pq_relation::PATH_SPEND_KEY {
        return Ok(h);
    }
    h.p1 = st.path == pq_relation::PATH_SPEND_KEY_AND_VIEW_KEY;
    h.p2 = st.path == pq_relation::PATH_SEED;
    if !h.p1 && !h.p2 {
        return Err("unknown path".into());
    }
    h.use_tx = w.tx_key_used;
    h.use_aux = w.tx_aux_key_used;
    let r = if h.use_tx { l.tx_key } else { l.tx_aux_key };
    let (rx, ry) = scan::decompress_native(&r).ok_or("R is not a point")?;
    h.view = w.view_secret_key;
    let v = BigUint::from_bytes_le(&reduce(&w.view_secret_key));
    let v8 = crate::field25519::to_bytes::<32>(&(v * BigUint::from(8u8)));
    let mut scratch = ByteCounts::default();
    h.smul_out = smul::trace::<F>(&[smul::Job { scalar: v8, x: rx, y: ry, active: true }], &mut scratch, &mut vec![]).1.remove(0);
    if h.p2 {
        h.s = w.address_secret_key;
        h.major_minor[..4].copy_from_slice(&w.subaddress_major.to_le_bytes());
        h.major_minor[4..].copy_from_slice(&w.subaddress_minor.to_le_bytes());
        use pq_relation::kdf;
        match w.key_derivation_scheme {
            kdf::LEDGER | kdf::WALLET2_ELECTRUM_HASHED => h.keccak_seed = true,
            kdf::MYMONERO => h.mymonero = true,
            kdf::POLYSEED => h.polyseed = true,
            kdf::TREZOR => h.trezor = true,
            kdf::CAKE => h.cake = true,
            s => return Err(format!("key derivation scheme {} is not in the migration STARK yet", kdf::scheme_name(s))),
        }
        if kdf::seed_len(w.key_derivation_scheme) != Some(w.seed_derived.len()) {
            return Err("seed bytes have the wrong length for the scheme".into());
        }
        h.seed[..w.seed_derived.len()].copy_from_slice(&w.seed_derived);
        if h.polyseed {
            let job = pbkdf2::Job { password: h.seed[..32].try_into().unwrap(), salt: h.seed[32..64].try_into().unwrap() };
            h.pbkdf2_out = scan::pbkdf2_rounds(&job, polyseed_rounds);
        }
        if h.cake {
            let n = crate::field25519::SECP_N.big();
            let k = BigUint::from_bytes_be(&h.seed[..32]);
            if k == BigUint::from(0u8) || k >= n {
                return Err("cake: k_par is not a secp256k1 secret key".into());
            }
            h.cake_hints = scan::CakeHints::new(&h.seed[..32], &h.seed[32..64]);
        }
        if h.trezor {
            let (jobs, out) = sha512::jobs(&w.seed_derived);
            h.sha512_mid = jobs[1].h;
            h.sha512_out = out;
        }
    }
    Ok(h)
}
