//! The PQ transfer relation (1 to 16 inputs, 1 to 16 outputs) as a dedicated Plonky3 STARK, zero-knowledge: the
//! relation of `pq-relation/src/transfer.rs` with its Poseidon2 hashes (width 24, KoalaBear), proved in a fraction of
//! a second instead of SP1's minutes. The public statement is `pq_relation::transfer::TransferPublic`.
//!
//! One row is one Poseidon2 permutation `H(tag; a[8], b[8], c[7])`. A fixed (preprocessed) schedule, one per shape
//! (inputs, outputs), says what each row is:
//!
//! | rows | hash | a | b | c |
//! |---|---|---|---|---|
//! | for each input: | | | | |
//! | +0 | apk | k | 0 | 0 |
//! | +1 | owner (saved) | row above | rho | 0 |
//! | +2 | amount in | r | 0 | amount limbs |
//! | +3 | leaf | saved owner | row above | 0 |
//! | +4..+35 | node, level 0..31 | row above, or sibling | the other | 0 |
//! | +36 | key image | k | 0 | index low 16 bits, high 16 bits |
//! | for each output: | amount out | r | 0 | amount limbs |
//! | then | balance check | | | |
//!
//! Public values: root, fee (4 limbs), notes hash (16 x 16 bits), the key images, then each output's amount and
//! owner commitments. The owner commitments and the notes hash are only bound by the transcript.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL, KOALABEAR_S_BOX_DEGREE,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};
use p3_uni_stark::SubAirBuilder;
use pq_relation::poseidon2 as p2;
use pq_relation::transfer::TransferPublic;

pub mod prover;
pub mod sample;

pub type F = KoalaBear;

const W: usize = 24;
const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24;
type P2Air = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
type P2Cols<T> = Poseidon2Cols<T, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
const P2W: usize = num_cols::<W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>();

pub const DEPTH: usize = 32;
pub const MAX_INPUTS: usize = 16;
pub const MAX_OUTPUTS: usize = 16;
const ROWS_PER_INPUT: usize = 5 + DEPTH;

// rows within an input's block
const B_APK: usize = 0;
const B_OWNER: usize = 1;
const B_AMOUNT: usize = 2;
const B_LEAF: usize = 3;
const B_NODE: usize = 4;
const B_KEY_IMAGE: usize = 4 + DEPTH;

// main columns after the Poseidon2 ones
const C_K: usize = P2W;
const C_BIT: usize = C_K + 8;
const C_IDX_LO: usize = C_BIT + 1;
const C_IDX_HI: usize = C_IDX_LO + 1;
const C_SAVED: usize = C_IDX_HI + 1;
const C_ACC: usize = C_SAVED + 8;
const C_BITS: usize = C_ACC + 4;
const C_CARRY: usize = C_BITS + 64;
const CARRY_BITS: usize = 6;
pub const WIDTH: usize = C_CARRY + 3 * CARRY_BITS;

// preprocessed columns; then one column per key image and one per amount commitment out (1 on its row)
const S_APK: usize = 0;
const S_OWNER: usize = 1;
const S_AMOUNT: usize = 2;
const S_LEAF: usize = 3;
const S_NODE: usize = 4;
const S_KEY_IMAGE: usize = 5;
const S_BALANCE: usize = 6;
const S_ROOT: usize = 7;
const S_SAVE: usize = 8;
const S_SIGN: usize = 9;
const S_TAG: usize = 10;
// the next row's selectors, on this row: the AIR reads only the current row of the schedule
const N_APK: usize = 11;
const N_OWNER: usize = 12;
const N_LEAF: usize = 13;
const N_NODE: usize = 14;
const N_POW_LO: usize = 15;
const N_POW_HI: usize = 16;
const S_TARGETS: usize = 17;

// public values
const PV_ROOT: usize = 0;
const PV_FEE: usize = 8;
const PV_KEY_IMAGES: usize = 28;

fn constants() -> RoundConstants<F, W, HALF_FULL, PARTIAL> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

fn state(tag: u32, a: &p2::Digest, b: &p2::Digest, c: &[u32; 7]) -> [F; W] {
    let mut s = [F::ZERO; W];
    for i in 0..8 {
        s[i] = F::from_u32(a[i]);
        s[8 + i] = F::from_u32(b[i]);
    }
    for i in 0..7 {
        s[16 + i] = F::from_u32(c[i]);
    }
    s[23] = F::from_u32(tag);
    s
}

/// The shape of a transfer: its numbers of inputs and outputs. The schedule, and so the AIR, depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub inputs: usize,
    pub outputs: usize,
}

impl Shape {
    pub fn new(inputs: usize, outputs: usize) -> Option<Self> {
        ((1..=MAX_INPUTS).contains(&inputs) && (1..=MAX_OUTPUTS).contains(&outputs)).then_some(Self { inputs, outputs })
    }

    fn used_rows(&self) -> usize {
        ROWS_PER_INPUT * self.inputs + self.outputs + 1
    }

    fn out_row(&self, j: usize) -> usize {
        ROWS_PER_INPUT * self.inputs + j
    }

    fn balance_row(&self) -> usize {
        self.out_row(self.outputs)
    }

    pub fn num_public(&self) -> usize {
        PV_KEY_IMAGES + 8 * self.inputs + 16 * self.outputs
    }

    fn pv_amount_commitment(&self, j: usize) -> usize {
        PV_KEY_IMAGES + 8 * self.inputs + 16 * j
    }
}

/// The public values of a statement; None if its shape is out of range or a commitment, key image or root is not a
/// canonical digest (each u32 below p).
pub fn public_values(p: &TransferPublic) -> Option<Vec<F>> {
    let shape = Shape::new(p.key_images.len(), p.outputs.len())?;
    let d = |b: &[u8; 32]| p2::from_bytes(b).map(|d| d.map(F::from_u32));
    let mut pv = Vec::with_capacity(shape.num_public());
    pv.extend(d(&p.pq_root)?);
    pv.extend(p2::limbs(p.fee)[..4].iter().map(|&x| F::from_u32(x)));
    for i in 0..16 {
        pv.push(F::from_u32(u16::from_le_bytes([p.notes_hash[2 * i], p.notes_hash[2 * i + 1]]) as u32));
    }
    for ki in &p.key_images {
        pv.extend(d(ki)?);
    }
    for (owner, amount) in &p.outputs {
        pv.extend(d(amount)?);
        pv.extend(d(owner)?);
    }
    Some(pv)
}

/// The private witness of one input.
#[derive(Clone)]
pub struct Input {
    pub spend_key: [u8; 32],
    pub rho: [u8; 32],
    pub amount: u64,
    pub randomness: [u8; 32],
    pub leaf_index: u32,
    pub path: Vec<[u8; 32]>,
}

#[derive(Clone)]
pub struct Output {
    pub owner_commitment: [u8; 32],
    pub amount: u64,
    pub randomness: [u8; 32],
}

/// A transfer: its witness and the parts of its statement (root, fee, notes hash) the witness does not give.
#[derive(Clone)]
pub struct Transfer {
    pub pq_root: [u8; 32],
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub notes_hash: [u8; 32],
}

fn r(b: &[u8; 32]) -> p2::Digest {
    p2::from_random(b)
}

impl Transfer {
    pub fn shape(&self) -> Option<Shape> {
        Shape::new(self.inputs.len(), self.outputs.len())
    }

    /// The statement this witness proves (the key images and commitments it computes).
    pub fn public(&self) -> TransferPublic {
        TransferPublic {
            pq_root: self.pq_root,
            fee: self.fee,
            notes_hash: self.notes_hash,
            key_images: self.inputs.iter().map(|i| p2::to_bytes(&p2::key_image(&r(&i.spend_key), i.leaf_index))).collect(),
            outputs: self
                .outputs
                .iter()
                .map(|o| {
                    (p2::to_bytes(&r(&o.owner_commitment)), p2::to_bytes(&p2::amount_commitment(o.amount, &r(&o.randomness))))
                })
                .collect(),
        }
    }

    /// The main trace. The relation is not checked here: an invalid transfer gives a trace the proof refuses.
    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        let shape = self.shape().expect("1 to 16 inputs and outputs");
        assert!(rows >= shape.used_rows() && rows.is_power_of_two());
        const Z: p2::Digest = [0; 8];
        const Z7: [u32; 7] = [0; 7];

        let mut inputs: Vec<[F; W]> = Vec::with_capacity(rows);
        let mut owners = Vec::new();
        for i in &self.inputs {
            let k = r(&i.spend_key);
            let apk = p2::apk(&k);
            let owner = p2::owner_commitment(&apk, &r(&i.rho));
            let amount_c = p2::amount_commitment(i.amount, &r(&i.randomness));
            inputs.push(state(p2::TAG_APK, &k, &Z, &Z7));
            inputs.push(state(p2::TAG_OWNER, &apk, &r(&i.rho), &Z7));
            inputs.push(state(p2::TAG_AMOUNT, &r(&i.randomness), &Z, &p2::limbs(i.amount)));
            inputs.push(state(p2::TAG_LEAF, &owner, &amount_c, &Z7));
            let mut cur = p2::leaf(&owner, &amount_c);
            for level in 0..DEPTH {
                let sib = i.path.get(level).map(r).unwrap_or(Z);
                let (a, b) = if (i.leaf_index >> level) & 1 == 0 { (cur, sib) } else { (sib, cur) };
                inputs.push(state(p2::TAG_NODE, &a, &b, &Z7));
                cur = p2::node(&a, &b);
            }
            let mut c = Z7;
            c[0] = i.leaf_index & 0xffff;
            c[1] = i.leaf_index >> 16;
            inputs.push(state(p2::TAG_KEY_IMAGE, &k, &Z, &c));
            owners.push(owner);
        }
        for o in &self.outputs {
            inputs.push(state(p2::TAG_AMOUNT, &r(&o.randomness), &Z, &p2::limbs(o.amount)));
        }
        while inputs.len() < rows {
            inputs.push([F::ZERO; W]);
        }
        let p2_trace = generate_trace_rows::<F, GenericPoseidon2LinearLayersKoalaBear, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>(
            inputs,
            &constants(),
            0,
        );

        let mut values = vec![F::ZERO; rows * WIDTH];
        let (mut idx_lo, mut idx_hi) = (0u32, 0u32);
        let mut saved = Z;
        let mut k = Z;
        let mut acc = [0i64; 4];
        for row in 0..rows {
            let v = &mut values[row * WIDTH..(row + 1) * WIDTH];
            v[..P2W].copy_from_slice(&p2_trace.values[row * P2W..(row + 1) * P2W]);
            let in_block = row < ROWS_PER_INPUT * shape.inputs;
            let (input, at) = (row / ROWS_PER_INPUT, row % ROWS_PER_INPUT);
            if in_block && at == B_APK {
                k = r(&self.inputs[input].spend_key);
                idx_lo = 0;
                idx_hi = 0;
            }
            if in_block && (B_NODE..B_NODE + DEPTH).contains(&at) {
                let level = at - B_NODE;
                let bit = (self.inputs[input].leaf_index >> level) & 1;
                v[C_BIT] = F::from_u32(bit);
                if level < 16 {
                    idx_lo += bit << level;
                } else {
                    idx_hi += bit << (level - 16);
                }
            }
            for t in 0..8 {
                v[C_K + t] = F::from_u32(k[t]);
                v[C_SAVED + t] = F::from_u32(saved[t]);
            }
            v[C_IDX_LO] = F::from_u32(idx_lo);
            v[C_IDX_HI] = F::from_u32(idx_hi);
            for j in 0..4 {
                v[C_ACC + j] = F::from_i64(acc[j]);
            }
            let amount = if in_block && at == B_AMOUNT {
                Some((self.inputs[input].amount, 1))
            } else if row >= shape.out_row(0) && row < shape.balance_row() {
                Some((self.outputs[row - shape.out_row(0)].amount, -1))
            } else {
                None
            };
            if let Some((a, sign)) = amount {
                for b in 0..64 {
                    v[C_BITS + b] = F::from_u64((a >> b) & 1);
                }
                for (j, x) in acc.iter_mut().enumerate() {
                    *x += sign * ((a >> (16 * j)) & 0xffff) as i64;
                }
            }
            if row == shape.balance_row() {
                // carries of (inputs - outputs - fee) by 16-bit limbs, each stored as 6 bits of carry + 32
                let mut carry = 0i64;
                for j in 0..3 {
                    let d = acc[j] - ((self.fee >> (16 * j)) & 0xffff) as i64 + carry;
                    carry = d.div_euclid(1 << 16);
                    let u = (carry + 32).clamp(0, 63) as u64;
                    for t in 0..CARRY_BITS {
                        v[C_CARRY + CARRY_BITS * j + t] = F::from_u64((u >> t) & 1);
                    }
                }
            }
            if in_block && at == B_OWNER {
                saved = owners[input];
            }
        }
        RowMajorMatrix::new(values, WIDTH)
    }
}

pub struct TransferAir {
    p2: P2Air,
    pub shape: Shape,
    pub log_rows: usize,
}

impl TransferAir {
    /// The AIR of one shape, on 2^log_rows rows; None: the fewest a zero-knowledge proof can use (at least 128).
    pub fn new(shape: Shape, log_rows: Option<usize>) -> Self {
        let need = shape.used_rows().next_power_of_two().trailing_zeros() as usize;
        let log_rows = log_rows.unwrap_or(need.max(7)).max(need);
        Self { p2: P2Air::new(constants()), shape, log_rows }
    }

    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }

    fn pre_width(&self) -> usize {
        S_TARGETS + self.shape.inputs + self.shape.outputs
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let (rows, pw, shape) = (self.rows(), self.pre_width(), self.shape);
        let mut v = vec![F::ZERO; rows * pw];
        let mut set = |row: usize, c: usize, x: F| v[row * pw + c] = x;
        for i in 0..shape.inputs {
            let base = i * ROWS_PER_INPUT;
            set(base + B_APK, S_APK, F::ONE);
            set(base + B_APK, S_TAG, F::from_u32(p2::TAG_APK));
            set(base + B_OWNER, S_OWNER, F::ONE);
            set(base + B_OWNER, S_SAVE, F::ONE);
            set(base + B_OWNER, S_TAG, F::from_u32(p2::TAG_OWNER));
            set(base + B_AMOUNT, S_AMOUNT, F::ONE);
            set(base + B_AMOUNT, S_SIGN, F::ONE);
            set(base + B_AMOUNT, S_TAG, F::from_u32(p2::TAG_AMOUNT));
            set(base + B_LEAF, S_LEAF, F::ONE);
            set(base + B_LEAF, S_TAG, F::from_u32(p2::TAG_LEAF));
            for level in 0..DEPTH {
                let row = base + B_NODE + level;
                set(row, S_NODE, F::ONE);
                set(row, S_TAG, F::from_u32(p2::TAG_NODE));
                if level < 16 {
                    set(row - 1, N_POW_LO, F::from_u32(1 << level));
                } else {
                    set(row - 1, N_POW_HI, F::from_u32(1 << (level - 16)));
                }
            }
            set(base + B_NODE + DEPTH - 1, S_ROOT, F::ONE);
            set(base + B_KEY_IMAGE, S_KEY_IMAGE, F::ONE);
            set(base + B_KEY_IMAGE, S_TAG, F::from_u32(p2::TAG_KEY_IMAGE));
            set(base + B_KEY_IMAGE, S_TARGETS + i, F::ONE);
        }
        for j in 0..shape.outputs {
            let row = shape.out_row(j);
            set(row, S_AMOUNT, F::ONE);
            set(row, S_SIGN, F::NEG_ONE);
            set(row, S_TAG, F::from_u32(p2::TAG_AMOUNT));
            set(row, S_TARGETS + shape.inputs + j, F::ONE);
        }
        set(shape.balance_row(), S_BALANCE, F::ONE);
        for row in 0..rows - 1 {
            for (n, c) in [(N_APK, S_APK), (N_OWNER, S_OWNER), (N_LEAF, S_LEAF), (N_NODE, S_NODE)] {
                v[row * pw + n] = v[(row + 1) * pw + c];
            }
        }
        Some(RowMajorMatrix::new(v, pw))
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        self.shape.num_public()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let shape = self.shape;
        // every row is one Poseidon2 permutation
        {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, 0..P2W);
            self.p2.eval(&mut sub);
        }

        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre = builder.preprocessed().clone();
        let s: Vec<AB::Var> = pre.current_slice().to_vec();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();

        let p2_local: &P2Cols<AB::Var> = local[..P2W].borrow();
        let p2_next: &P2Cols<AB::Var> = next[..P2W].borrow();
        let inp: Vec<AB::Expr> = p2_local.inputs.iter().map(|&x| x.into()).collect();
        let inp_next: Vec<AB::Expr> = p2_next.inputs.iter().map(|&x| x.into()).collect();
        let out: Vec<AB::Expr> = p2_local.ending_full_rounds[HALF_FULL - 1].post[..8].iter().map(|&x| x.into()).collect();
        let col = |c: usize| -> AB::Expr { local[c].into() };
        let col_next = |c: usize| -> AB::Expr { next[c].into() };
        let sel = |c: usize| -> AB::Expr { s[c].into() };

        // the schedule's tag, so the kinds of hash never collide
        builder.assert_eq(inp[23].clone(), sel(S_TAG));

        // booleans
        builder.assert_bool(col(C_BIT));
        for b in 0..64 {
            builder.assert_bool(col(C_BITS + b));
        }
        for b in 0..3 * CARRY_BITS {
            builder.assert_bool(col(C_CARRY + b));
        }

        // accumulators start at zero
        for j in 0..4 {
            builder.when_first_row().assert_zero(col(C_ACC + j));
        }
        builder.when_first_row().assert_zero(col(C_IDX_LO));
        builder.when_first_row().assert_zero(col(C_IDX_HI));

        // apk = H(k); unused inputs are zero
        for i in 0..8 {
            builder.when(sel(S_APK)).assert_eq(inp[i].clone(), col(C_K + i));
            builder.when(sel(S_APK)).assert_zero(inp[8 + i].clone());
        }
        for i in 16..23 {
            for z in [S_APK, S_OWNER, S_LEAF, S_NODE] {
                builder.when(sel(z)).assert_zero(inp[i].clone());
            }
        }
        // amount commitments: b is zero, c holds the 4 limbs of the 64 bits
        for i in 0..8 {
            builder.when(sel(S_AMOUNT)).assert_zero(inp[8 + i].clone());
        }
        for j in 0..4 {
            let mut limb = AB::Expr::ZERO;
            for t in 0..16 {
                limb += col(C_BITS + 16 * j + t) * F::from_u32(1 << t);
            }
            builder.when(sel(S_AMOUNT)).assert_eq(inp[16 + j].clone(), limb);
        }
        for i in 20..23 {
            builder.when(sel(S_AMOUNT)).assert_zero(inp[i].clone());
        }
        // key image = H(k, leaf index), the index that the Merkle path's bits make
        for i in 0..8 {
            builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[i].clone(), col(C_K + i));
            builder.when(sel(S_KEY_IMAGE)).assert_zero(inp[8 + i].clone());
        }
        builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[16].clone(), col(C_IDX_LO));
        builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[17].clone(), col(C_IDX_HI));
        for i in 18..23 {
            builder.when(sel(S_KEY_IMAGE)).assert_zero(inp[i].clone());
        }

        // public values: every input's root; each key image and amount commitment out on its row
        for t in 0..8 {
            builder.when(sel(S_ROOT)).assert_eq(out[t].clone(), pv[PV_ROOT + t].clone());
            for i in 0..shape.inputs {
                builder.when(sel(S_TARGETS + i)).assert_eq(out[t].clone(), pv[PV_KEY_IMAGES + 8 * i + t].clone());
            }
            for j in 0..shape.outputs {
                builder
                    .when(sel(S_TARGETS + shape.inputs + j))
                    .assert_eq(out[t].clone(), pv[shape.pv_amount_commitment(j) + t].clone());
            }
        }

        // balance: inputs - outputs - fee = 0, limb by limb with carries (carry = 6 bits - 32)
        let carry = |j: usize| -> AB::Expr {
            let mut c = AB::Expr::ZERO;
            for t in 0..CARRY_BITS {
                c += col(C_CARRY + CARRY_BITS * j + t) * F::from_u32(1 << t);
            }
            c - AB::Expr::from(F::from_u32(32))
        };
        let base = F::from_u32(1 << 16);
        let d = |j: usize| -> AB::Expr { col(C_ACC + j) - pv[PV_FEE + j].clone() };
        builder.when(sel(S_BALANCE)).assert_eq(d(0), carry(0) * base);
        builder.when(sel(S_BALANCE)).assert_eq(d(1) + carry(0), carry(1) * base);
        builder.when(sel(S_BALANCE)).assert_eq(d(2) + carry(1), carry(2) * base);
        builder.when(sel(S_BALANCE)).assert_zero(d(3) + carry(2));

        // from one row to the next
        let mut t = builder.when_transition();
        let keep = AB::Expr::ONE - sel(N_APK);
        for i in 0..8 {
            // one spend key in each input's block
            t.assert_zero(keep.clone() * (col_next(C_K + i) - col(C_K + i)));
            // the saved digest (the owner commitment)
            t.assert_eq(col_next(C_SAVED + i), col(C_SAVED + i) + sel(S_SAVE) * (out[i].clone() - col(C_SAVED + i)));
            // owner commitment of apk; leaf of (saved owner, amount commitment)
            t.assert_zero(sel(N_OWNER) * (inp_next[i].clone() - out[i].clone()));
            t.assert_zero(sel(N_LEAF) * (inp_next[i].clone() - col(C_SAVED + i)));
            t.assert_zero(sel(N_LEAF) * (inp_next[8 + i].clone() - out[i].clone()));
            // a node takes the row above as its left (bit 0) or right (bit 1) child
            let (a, b) = (inp_next[i].clone(), inp_next[8 + i].clone());
            t.assert_zero(sel(N_NODE) * (a.clone() - out[i].clone() + col_next(C_BIT) * (b - a)));
        }
        // the leaf index from the path's bits, from zero at each input
        t.assert_eq(col_next(C_IDX_LO), keep.clone() * col(C_IDX_LO) + sel(N_POW_LO) * col_next(C_BIT));
        t.assert_eq(col_next(C_IDX_HI), keep * col(C_IDX_HI) + sel(N_POW_HI) * col_next(C_BIT));
        // amounts in minus amounts out, by limb
        for j in 0..4 {
            t.assert_eq(col_next(C_ACC + j), col(C_ACC + j) + sel(S_SIGN) * inp[16 + j].clone());
        }
    }
}
