//! The PQ transfer relation (1 input, 2 outputs) as a dedicated Plonky3 STARK, to measure what a prover made for
//! the job costs against SP1. Same relation as `pq-relation/src/transfer.rs`, but every hash is Poseidon2 (width 24,
//! KoalaBear) instead of Keccak, and values are field elements (a digest or key is 8 elements, about 248 bits).
//!
//! - `apk = H(APK; k)`, owner commitment `H(OWNER; apk, rho)`, amount commitment `H(AMOUNT; r, amount limbs)`
//! - leaf `H(LEAF; owner, amount commitment)`, Merkle tree of depth 32 with nodes `H(NODE; left, right)`
//! - key image `H(KEY_IMAGE; k, leaf index)`
//!
//! The proof shows, for public (root, key image, the two new amount commitments, fee; and, bound by the transcript,
//! the two new owner commitments and the notes hash): the input is a leaf of the tree with that root, owned by `k`,
//! with that key image, and its amount equals the two new amounts plus the fee (16-bit limbs, each range checked).
//!
//! One row is one Poseidon2 permutation `H(tag; a[8], b[8], c[7])` = the first 8 elements of
//! `Poseidon2(a || b || c || tag)`. A fixed (preprocessed) schedule says what each row is:
//!
//! | row | hash | a | b | c |
//! |---|---|---|---|---|
//! | 0 | apk | k | 0 | 0 |
//! | 1 | owner (saved) | row 0 | rho | 0 |
//! | 2 | amount in | r | 0 | amount limbs |
//! | 3 | leaf | saved owner | row 2 | 0 |
//! | 4..35 | node, level 0..31 | row above, or sibling | the other | 0 |
//! | 36 | key image | k | 0 | index low 16 bits, high 16 bits |
//! | 37, 38 | amount out | r | 0 | amount limbs |
//! | 39 | balance check | | | |

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    default_koalabear_poseidon2_24, GenericPoseidon2LinearLayersKoalaBear, KoalaBear,
    KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL, KOALABEAR_S_BOX_DEGREE,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};
use p3_symmetric::Permutation;
use p3_uni_stark::SubAirBuilder;

pub type F = KoalaBear;
pub type Digest = [F; 8];

const W: usize = 24;
const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24;
type P2Air = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
type P2Cols<T> = Poseidon2Cols<T, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
const P2W: usize = num_cols::<W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>();

pub const DEPTH: usize = 32;
/// Rows used by the relation; the trace is padded to a power of two, at least this.
pub const MIN_ROWS: usize = 64;

// tags (last state element): domain separation between the kinds of hash
pub const TAG_PAD: u32 = 0;
pub const TAG_APK: u32 = 1;
pub const TAG_OWNER: u32 = 2;
pub const TAG_AMOUNT: u32 = 3;
pub const TAG_LEAF: u32 = 4;
pub const TAG_NODE: u32 = 5;
pub const TAG_KEY_IMAGE: u32 = 6;

// rows
const R_APK: usize = 0;
const R_OWNER: usize = 1;
const R_AMOUNT_IN: usize = 2;
const R_LEAF: usize = 3;
const R_NODE: usize = 4;
const R_ROOT: usize = R_NODE + DEPTH - 1;
const R_KEY_IMAGE: usize = R_NODE + DEPTH;
const R_OUT1: usize = R_KEY_IMAGE + 1;
const R_OUT2: usize = R_KEY_IMAGE + 2;
const R_BALANCE: usize = R_KEY_IMAGE + 3;

// main columns after the Poseidon2 ones
const C_K: usize = P2W;
const C_BIT: usize = C_K + 8;
const C_IDX_LO: usize = C_BIT + 1;
const C_IDX_HI: usize = C_IDX_LO + 1;
const C_SAVED: usize = C_IDX_HI + 1;
const C_ACC: usize = C_SAVED + 8;
const C_BITS: usize = C_ACC + 4;
const C_CARRY: usize = C_BITS + 64;
pub const WIDTH: usize = C_CARRY + 12;

// preprocessed columns
const S_APK: usize = 0;
const S_OWNER: usize = 1;
const S_AMOUNT: usize = 2;
const S_LEAF: usize = 3;
const S_NODE: usize = 4;
const S_KEY_IMAGE: usize = 5;
const S_BALANCE: usize = 6;
const S_ROOT: usize = 7;
const S_OUT1: usize = 8;
const S_OUT2: usize = 9;
const S_SAVE: usize = 10;
const S_SIGN: usize = 11;
const S_TAG: usize = 12;
const S_POW_LO: usize = 13;
const S_POW_HI: usize = 14;
// the next row's selectors, on this row: the AIR reads only the current row of the schedule
const N_OWNER: usize = 15;
const N_LEAF: usize = 16;
const N_NODE: usize = 17;
const N_POW_LO: usize = 18;
const N_POW_HI: usize = 19;
const PRE_WIDTH: usize = 20;

// public values
pub const PV_ROOT: usize = 0;
pub const PV_KEY_IMAGE: usize = 8;
pub const PV_AC1: usize = 16;
pub const PV_AC2: usize = 24;
pub const PV_FEE: usize = 32;
pub const PV_OC1: usize = 36;
pub const PV_OC2: usize = 44;
pub const PV_NOTES: usize = 52;
pub const NUM_PUBLIC: usize = 60;

fn constants() -> RoundConstants<F, W, HALF_FULL, PARTIAL> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

fn state(tag: u32, a: &Digest, b: &Digest, c: &[F; 7]) -> [F; W] {
    let mut s = [F::ZERO; W];
    s[..8].copy_from_slice(a);
    s[8..16].copy_from_slice(b);
    s[16..23].copy_from_slice(c);
    s[23] = F::from_u32(tag);
    s
}

/// `H(tag; a, b, c)`: the first 8 elements of Poseidon2 (width 24) of `a || b || c || tag`.
pub fn hash(tag: u32, a: &Digest, b: &Digest, c: &[F; 7]) -> Digest {
    let mut s = state(tag, a, b, c);
    default_koalabear_poseidon2_24().permute_mut(&mut s);
    s[..8].try_into().unwrap()
}

pub fn limbs(amount: u64) -> [F; 7] {
    let mut c = [F::ZERO; 7];
    for (j, x) in c.iter_mut().take(4).enumerate() {
        *x = F::from_u32(((amount >> (16 * j)) & 0xffff) as u32);
    }
    c
}

const Z: Digest = [F::ZERO; 8];
const Z7: [F; 7] = [F::ZERO; 7];

pub fn apk(k: &Digest) -> Digest {
    hash(TAG_APK, k, &Z, &Z7)
}
pub fn owner_commitment(apk: &Digest, rho: &Digest) -> Digest {
    hash(TAG_OWNER, apk, rho, &Z7)
}
pub fn amount_commitment(amount: u64, r: &Digest) -> Digest {
    hash(TAG_AMOUNT, r, &Z, &limbs(amount))
}
pub fn leaf(owner: &Digest, amount_c: &Digest) -> Digest {
    hash(TAG_LEAF, owner, amount_c, &Z7)
}
pub fn node(left: &Digest, right: &Digest) -> Digest {
    hash(TAG_NODE, left, right, &Z7)
}
pub fn key_image(k: &Digest, index: u32) -> Digest {
    let mut c = Z7;
    c[0] = F::from_u32(index & 0xffff);
    c[1] = F::from_u32(index >> 16);
    hash(TAG_KEY_IMAGE, k, &Z, &c)
}
pub fn root_from_path(mut cur: Digest, index: u32, path: &[Digest; DEPTH]) -> Digest {
    for (level, sib) in path.iter().enumerate() {
        cur = if (index >> level) & 1 == 0 { node(&cur, sib) } else { node(sib, &cur) };
    }
    cur
}

pub struct Output {
    pub owner_commitment: Digest,
    pub amount: u64,
    pub randomness: Digest,
}

/// The private witness and public values of a 1 in -> 2 out transfer.
pub struct Transfer {
    pub spend_key: Digest,
    pub rho: Digest,
    pub amount: u64,
    pub randomness: Digest,
    pub leaf_index: u32,
    pub path: [Digest; DEPTH],
    pub outputs: [Output; 2],
    pub fee: u64,
    pub notes_hash: Digest,
}

impl Transfer {
    /// The public values the verifier checks the proof against (what a node knows).
    pub fn public_values(&self) -> Vec<F> {
        let owner = owner_commitment(&apk(&self.spend_key), &self.rho);
        let l = leaf(&owner, &amount_commitment(self.amount, &self.randomness));
        let mut pv = Vec::with_capacity(NUM_PUBLIC);
        pv.extend(root_from_path(l, self.leaf_index, &self.path));
        pv.extend(key_image(&self.spend_key, self.leaf_index));
        for o in &self.outputs {
            pv.extend(amount_commitment(o.amount, &o.randomness));
        }
        pv.extend(&limbs(self.fee)[..4]);
        for o in &self.outputs {
            pv.extend(o.owner_commitment);
        }
        pv.extend(self.notes_hash);
        pv
    }

    /// The main trace. The relation is not checked here: an invalid transfer gives a trace the proof refuses.
    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        let k = self.spend_key;
        let apk_ = apk(&k);
        let owner = owner_commitment(&apk_, &self.rho);
        let amount_c = amount_commitment(self.amount, &self.randomness);
        let mut inputs: Vec<[F; W]> = Vec::with_capacity(rows);
        inputs.push(state(TAG_APK, &k, &Z, &Z7));
        inputs.push(state(TAG_OWNER, &apk_, &self.rho, &Z7));
        inputs.push(state(TAG_AMOUNT, &self.randomness, &Z, &limbs(self.amount)));
        inputs.push(state(TAG_LEAF, &owner, &amount_c, &Z7));
        let mut cur = leaf(&owner, &amount_c);
        for (level, sib) in self.path.iter().enumerate() {
            let (a, b) = if (self.leaf_index >> level) & 1 == 0 { (cur, *sib) } else { (*sib, cur) };
            inputs.push(state(TAG_NODE, &a, &b, &Z7));
            cur = node(&a, &b);
        }
        let mut c = Z7;
        c[0] = F::from_u32(self.leaf_index & 0xffff);
        c[1] = F::from_u32(self.leaf_index >> 16);
        inputs.push(state(TAG_KEY_IMAGE, &k, &Z, &c));
        for o in &self.outputs {
            inputs.push(state(TAG_AMOUNT, &o.randomness, &Z, &limbs(o.amount)));
        }
        while inputs.len() < rows {
            inputs.push([F::ZERO; W]);
        }
        let p2 = generate_trace_rows::<F, GenericPoseidon2LinearLayersKoalaBear, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>(
            inputs,
            &constants(),
            0,
        );

        let mut values = vec![F::ZERO; rows * WIDTH];
        let amounts = [self.amount, self.outputs[0].amount, self.outputs[1].amount];
        let (mut idx_lo, mut idx_hi) = (0u32, 0u32);
        let mut saved = Z;
        let mut acc = [0i64; 4];
        for r in 0..rows {
            let row = &mut values[r * WIDTH..(r + 1) * WIDTH];
            row[..P2W].copy_from_slice(&p2.values[r * P2W..(r + 1) * P2W]);
            row[C_K..C_K + 8].copy_from_slice(&k);
            if (R_NODE..R_NODE + DEPTH).contains(&r) {
                let level = r - R_NODE;
                let bit = (self.leaf_index >> level) & 1;
                row[C_BIT] = F::from_u32(bit);
                if level < 16 {
                    idx_lo += bit << level;
                } else {
                    idx_hi += bit << (level - 16);
                }
            }
            row[C_IDX_LO] = F::from_u32(idx_lo);
            row[C_IDX_HI] = F::from_u32(idx_hi);
            row[C_SAVED..C_SAVED + 8].copy_from_slice(&saved);
            for j in 0..4 {
                row[C_ACC + j] = F::from_i64(acc[j]);
            }
            let amount = match r {
                R_AMOUNT_IN => Some((0, 1)),
                R_OUT1 => Some((1, -1)),
                R_OUT2 => Some((2, -1)),
                _ => None,
            };
            if let Some((i, sign)) = amount {
                for b in 0..64 {
                    row[C_BITS + b] = F::from_u64((amounts[i] >> b) & 1);
                }
                for (j, a) in acc.iter_mut().enumerate() {
                    *a += sign * ((amounts[i] >> (16 * j)) & 0xffff) as i64;
                }
            }
            if r == R_BALANCE {
                // carries of (in - out1 - out2 - fee) by 16-bit limbs, each stored as 3 bits of carry + 4
                let mut carry = 0i64;
                for j in 0..3 {
                    let d = acc[j] - ((self.fee >> (16 * j)) & 0xffff) as i64 + carry;
                    carry = d.div_euclid(1 << 16);
                    let u = (carry + 4).clamp(0, 7) as u64;
                    for t in 0..3 {
                        row[C_CARRY + 3 * j + t] = F::from_u64((u >> t) & 1);
                    }
                }
            }
            if r == R_OWNER {
                saved = owner;
            }
        }
        RowMajorMatrix::new(values, WIDTH)
    }
}

pub struct TransferAir {
    p2: P2Air,
    pub log_rows: usize,
}

impl TransferAir {
    /// `log_rows`: the trace has 2^log_rows rows, at least 64 (6). A zero-knowledge proof needs more (8): its
    /// queries must not reveal the trace.
    pub fn new(log_rows: usize) -> Self {
        assert!(1 << log_rows >= MIN_ROWS);
        Self { p2: P2Air::new(constants()), log_rows }
    }

    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let rows = self.rows();
        let mut v = vec![F::ZERO; rows * PRE_WIDTH];
        let mut set = |r: usize, c: usize, x: F| v[r * PRE_WIDTH + c] = x;
        let tags = |r: usize| match r {
            R_APK => TAG_APK,
            R_OWNER => TAG_OWNER,
            R_AMOUNT_IN | R_OUT1 | R_OUT2 => TAG_AMOUNT,
            R_LEAF => TAG_LEAF,
            R_KEY_IMAGE => TAG_KEY_IMAGE,
            r if (R_NODE..R_NODE + DEPTH).contains(&r) => TAG_NODE,
            _ => TAG_PAD,
        };
        for r in 0..rows {
            set(r, S_TAG, F::from_u32(tags(r)));
        }
        set(R_APK, S_APK, F::ONE);
        set(R_OWNER, S_OWNER, F::ONE);
        set(R_OWNER, S_SAVE, F::ONE);
        for r in [R_AMOUNT_IN, R_OUT1, R_OUT2] {
            set(r, S_AMOUNT, F::ONE);
        }
        set(R_AMOUNT_IN, S_SIGN, F::ONE);
        set(R_OUT1, S_SIGN, F::NEG_ONE);
        set(R_OUT2, S_SIGN, F::NEG_ONE);
        set(R_LEAF, S_LEAF, F::ONE);
        for level in 0..DEPTH {
            let r = R_NODE + level;
            set(r, S_NODE, F::ONE);
            if level < 16 {
                set(r, S_POW_LO, F::from_u32(1 << level));
            } else {
                set(r, S_POW_HI, F::from_u32(1 << (level - 16)));
            }
        }
        set(R_ROOT, S_ROOT, F::ONE);
        set(R_KEY_IMAGE, S_KEY_IMAGE, F::ONE);
        set(R_OUT1, S_OUT1, F::ONE);
        set(R_OUT2, S_OUT2, F::ONE);
        set(R_BALANCE, S_BALANCE, F::ONE);
        for r in 0..rows - 1 {
            for (n, c) in [(N_OWNER, S_OWNER), (N_LEAF, S_LEAF), (N_NODE, S_NODE), (N_POW_LO, S_POW_LO), (N_POW_HI, S_POW_HI)] {
                v[r * PRE_WIDTH + n] = v[(r + 1) * PRE_WIDTH + c];
            }
        }
        Some(RowMajorMatrix::new(v, PRE_WIDTH))
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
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
        // the next row's selectors, stored on this row
        let sel_next = |c: usize| -> AB::Expr {
            let n = match c {
                S_OWNER => N_OWNER,
                S_LEAF => N_LEAF,
                S_NODE => N_NODE,
                S_POW_LO => N_POW_LO,
                S_POW_HI => N_POW_HI,
                _ => unreachable!(),
            };
            s[n].into()
        };

        // the schedule's tag, so the kinds of hash never collide
        builder.assert_eq(inp[23].clone(), sel(S_TAG));

        // booleans
        builder.assert_bool(col(C_BIT));
        for b in 0..64 {
            builder.assert_bool(col(C_BITS + b));
        }
        for b in 0..12 {
            builder.assert_bool(col(C_CARRY + b));
        }

        // accumulators start at zero
        for j in 0..4 {
            builder.when_first_row().assert_zero(col(C_ACC + j));
        }
        builder.when_first_row().assert_zero(col(C_IDX_LO));
        builder.when_first_row().assert_zero(col(C_IDX_HI));

        // apk = H(k)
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

        // public values: the root, the key image and the two new amount commitments
        for i in 0..8 {
            builder.when(sel(S_ROOT)).assert_eq(out[i].clone(), pv[PV_ROOT + i].clone());
            builder.when(sel(S_KEY_IMAGE)).assert_eq(out[i].clone(), pv[PV_KEY_IMAGE + i].clone());
            builder.when(sel(S_OUT1)).assert_eq(out[i].clone(), pv[PV_AC1 + i].clone());
            builder.when(sel(S_OUT2)).assert_eq(out[i].clone(), pv[PV_AC2 + i].clone());
        }

        // balance: in - out1 - out2 - fee = 0, limb by limb with carries (carry = 3 bits - 4)
        let carry = |j: usize| -> AB::Expr {
            col(C_CARRY + 3 * j) + col(C_CARRY + 3 * j + 1) * F::TWO + col(C_CARRY + 3 * j + 2) * F::from_u32(4)
                - AB::Expr::from(F::from_u32(4))
        };
        let base = F::from_u32(1 << 16);
        let d = |j: usize| -> AB::Expr { col(C_ACC + j) - pv[PV_FEE + j].clone() };
        builder.when(sel(S_BALANCE)).assert_eq(d(0), carry(0) * base);
        builder.when(sel(S_BALANCE)).assert_eq(d(1) + carry(0), carry(1) * base);
        builder.when(sel(S_BALANCE)).assert_eq(d(2) + carry(1), carry(2) * base);
        builder.when(sel(S_BALANCE)).assert_zero(d(3) + carry(2));

        // from one row to the next
        let mut t = builder.when_transition();
        for i in 0..8 {
            // the same spend key on every row
            t.assert_eq(col_next(C_K + i), col(C_K + i));
            // the saved digest (the owner commitment)
            t.assert_eq(col_next(C_SAVED + i), col(C_SAVED + i) + sel(S_SAVE) * (out[i].clone() - col(C_SAVED + i)));
            // owner commitment of apk; leaf of (saved owner, amount commitment)
            t.assert_zero(sel_next(S_OWNER) * (inp_next[i].clone() - out[i].clone()));
            t.assert_zero(sel_next(S_LEAF) * (inp_next[i].clone() - col(C_SAVED + i)));
            t.assert_zero(sel_next(S_LEAF) * (inp_next[8 + i].clone() - out[i].clone()));
            // a node takes the row above as its left (bit 0) or right (bit 1) child
            let (a, b) = (inp_next[i].clone(), inp_next[8 + i].clone());
            t.assert_zero(sel_next(S_NODE) * (a.clone() - out[i].clone() + col_next(C_BIT) * (b - a)));
        }
        // the leaf index from the path's bits
        t.assert_eq(col_next(C_IDX_LO), col(C_IDX_LO) + sel_next(S_POW_LO) * col_next(C_BIT));
        t.assert_eq(col_next(C_IDX_HI), col(C_IDX_HI) + sel_next(S_POW_HI) * col_next(C_BIT));
        // amounts in minus amounts out, by limb
        for j in 0..4 {
            t.assert_eq(col_next(C_ACC + j), col(C_ACC + j) + sel(S_SIGN) * inp[16 + j].clone());
        }
    }
}
