//! The PQ transfer relation (1 to 16 inputs, 1 to 16 outputs) as a dedicated Plonky3 STARK, zero-knowledge: the
//! relation of `pq-relation/src/transfer.rs` with its Poseidon2 hashes (width 32, KoalaBear), proved in a fraction of
//! a second instead of SP1's minutes. The public statement is `pq_relation::transfer::TransferPublic`.
//!
//! Each Poseidon2 permutation `H(tag; a[12], b[12], c[7])` takes two rows, which keeps the trace narrow: the first
//! holds its input, the first four full rounds and 16 partial rounds; the second the state after them, the other 15
//! partial rounds and the last four full rounds, whose output is the hash. Both rows also carry the other columns. A
//! fixed (preprocessed) schedule, one per shape (inputs, outputs), says what each permutation is (rows below count
//! permutations; each is two rows of the trace):
//!
//! | rows | hash | a | b | c |
//! |---|---|---|---|---|
//! | for each input: | | | | |
//! | +0 | apk | kps | kgi | 0 |
//! | +1 | owner (saved) | row above | rho | 0 |
//! | +2 | amount in | r | 0 | amount limbs |
//! | +3 | leaf | saved owner | row above | 0 |
//! | +4..+35 | node, level 0..31 | row above, or sibling | the other | 0 |
//! | +36 | key image | kgi | 0 | index low 16 bits, high 16 bits |
//! | +37..+39 | limbs 1 to 3 of the amount in, 16 bits each (limb 0 is checked on its own row) | | | |
//! | for each output: | amount out, then its limbs 1 to 3 | r | 0 | amount limbs |
//! | then 3 rows | balance check, one 16-bit limb carry a row | | | |
//!
//! Public values: root, fee (4 limbs), notes hash (24 x 16 bits), the key images, then each output's amount and
//! owner commitments, then one enable bit per input slot and per output slot. The owner commitments and the notes
//! hash are only bound by the transcript.
//!
//! Every transfer is proved in one canonical shape, `CANONICAL` (4 input slots, 16 output slots, 227 of the 256 rows
//! every proof uses anyway), so every transfer proof has the same verifier and so does every block proof of the same
//! number of transfers. A transfer with fewer inputs or outputs leaves slots disabled: a disabled slot's root, key
//! image and commitment are not checked, its amount must be zero, its public values are zero, and enabled slots come
//! first.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_32, KOALABEAR_POSEIDON2_RC_32_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_32_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use pq_relation::poseidon2 as p2;
use pq_relation::transfer::TransferPublic;

pub mod prover;
pub mod sample;

pub type F = KoalaBear;

const W: usize = 32;
/// A digest: the first D elements of a permutation's output. The inputs are a at 0, b at B0, c (7 elements) at C0,
/// and the tag last.
const D: usize = p2::DIGEST;
const B0: usize = D;
const C0: usize = 2 * D;
const TAG: usize = W - 1;
const HALF_FULL: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_32;
/// partial rounds on a permutation's first row; the rest are on its second
const SPLIT: usize = 16;
type Linear = GenericPoseidon2LinearLayersKoalaBear;
// the Poseidon2 columns, the same on both rows of a permutation: the state it starts from (the input, or the state
// after the first row), four full rounds, and the S-box outputs of the partial rounds
const P_IN: usize = 0;
const P_FULL: usize = W;
const P_PART: usize = P_FULL + HALF_FULL * W;
const P2W: usize = P_PART + SPLIT;
/// the hash: the first D elements after the last full round, on the second row
const P_OUT: usize = P_FULL + (HALF_FULL - 1) * W;

pub const DEPTH: usize = 32;
pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 16;
/// The one shape every transfer is proved in.
pub const CANONICAL: Shape = Shape { inputs: MAX_INPUTS, outputs: MAX_OUTPUTS };
const ROWS_PER_INPUT: usize = 8 + DEPTH;

// rows within an input's block
const B_APK: usize = 0;
const B_OWNER: usize = 1;
const B_AMOUNT: usize = 2;
const B_LEAF: usize = 3;
const B_NODE: usize = 4;
const B_KEY_IMAGE: usize = 4 + DEPTH;
const B_LIMB: usize = 5 + DEPTH;

// main columns after the Poseidon2 ones
// kps, the prove-spend key, and kgi, the generate-image key, of the input
const C_K: usize = P2W;
const C_G: usize = C_K + D;
const C_BIT: usize = C_G + D;
const C_IDX_LO: usize = C_BIT + 1;
const C_IDX_HI: usize = C_IDX_LO + 1;
const C_SAVED: usize = C_IDX_HI + 1;
const C_ACC: usize = C_SAVED + D;
// 16 bits: of one amount limb, or of one carry (6 bits) on the balance rows
const C_BITS: usize = C_ACC + 4;
// amount limbs 1 to 3, kept from the amount row to the rows that check them
const C_Q: usize = C_BITS + 16;
const CARRY_BITS: usize = 6;
pub const WIDTH: usize = C_Q + 3;

// preprocessed columns; then one column per key image and one per amount commitment out (1 on its row)
const S_APK: usize = 0;
const S_OWNER: usize = 1;
const S_AMOUNT: usize = 2;
const S_LEAF: usize = 3;
const S_NODE: usize = 4;
const S_KEY_IMAGE: usize = 5;
const S_ROOT: usize = 6;
const S_SAVE: usize = 7;
const S_SIGN: usize = 8;
const S_TAG: usize = 9;
// the next row's selectors, on this row: the AIR reads only the current row of the schedule
const N_APK: usize = 10;
const N_OWNER: usize = 11;
const N_LEAF: usize = 12;
const N_NODE: usize = 13;
const N_POW_LO: usize = 14;
const N_POW_HI: usize = 15;
const S_LIMB: usize = 16;
const S_SHIFT: usize = 17;
const N_AMOUNT: usize = 18;
const S_BAL0: usize = 19;
const S_BAL1: usize = 20;
const S_BAL2: usize = 21;
const S_TARGETS: usize = 22;

// public values
const PV_ROOT: usize = 0;
const PV_FEE: usize = D;
const PV_NOTES: usize = PV_FEE + 4;
/// the notes hash as 16-bit limbs
const NOTES_LIMBS: usize = p2::BYTES / 2;
const PV_KEY_IMAGES: usize = PV_NOTES + NOTES_LIMBS;

/// One permutation's two rows of Poseidon2 columns.
fn permutation_rows(input: [F; W]) -> ([F; P2W], [F; P2W]) {
    fn full(s: &mut [F; W], rc: &[F; W]) {
        for i in 0..W {
            s[i] = (s[i] + rc[i]).cube();
        }
        Linear::external_linear_layer(s);
    }
    fn partial(s: &mut [F; W], rc: F) -> F {
        s[0] = (s[0] + rc).cube();
        let x = s[0];
        Linear::internal_linear_layer(s);
        x
    }
    let (mut a, mut b) = ([F::ZERO; P2W], [F::ZERO; P2W]);
    a[P_IN..P_IN + W].copy_from_slice(&input);
    let mut s = input;
    Linear::external_linear_layer(&mut s);
    for r in 0..HALF_FULL {
        full(&mut s, &KOALABEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL[r]);
        a[P_FULL + r * W..P_FULL + (r + 1) * W].copy_from_slice(&s);
    }
    for r in 0..SPLIT {
        a[P_PART + r] = partial(&mut s, KOALABEAR_POSEIDON2_RC_32_INTERNAL[r]);
    }
    b[P_IN..P_IN + W].copy_from_slice(&s);
    for r in SPLIT..PARTIAL {
        b[P_PART + r - SPLIT] = partial(&mut s, KOALABEAR_POSEIDON2_RC_32_INTERNAL[r]);
    }
    for r in 0..HALF_FULL {
        full(&mut s, &KOALABEAR_POSEIDON2_RC_32_EXTERNAL_FINAL[r]);
        b[P_FULL + r * W..P_FULL + (r + 1) * W].copy_from_slice(&s);
    }
    (a, b)
}

fn state(tag: u32, a: &p2::Digest, b: &p2::Digest, c: &[u32; 7]) -> [F; W] {
    let mut s = [F::ZERO; W];
    for i in 0..D {
        s[i] = F::from_u32(a[i]);
        s[B0 + i] = F::from_u32(b[i]);
    }
    for i in 0..7 {
        s[C0 + i] = F::from_u32(c[i]);
    }
    s[TAG] = F::from_u32(tag);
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
        ROWS_PER_INPUT * self.inputs + 4 * self.outputs + 3
    }

    fn out_row(&self, j: usize) -> usize {
        ROWS_PER_INPUT * self.inputs + 4 * j
    }

    fn balance_row(&self) -> usize {
        self.out_row(self.outputs)
    }

    pub fn num_public(&self) -> usize {
        PV_KEY_IMAGES + D * self.inputs + 2 * D * self.outputs + self.inputs + self.outputs
    }

    fn pv_enable_in(&self, i: usize) -> usize {
        PV_KEY_IMAGES + D * self.inputs + 2 * D * self.outputs + i
    }

    fn pv_enable_out(&self, j: usize) -> usize {
        self.pv_enable_in(self.inputs) + j
    }

    fn pv_amount_commitment(&self, j: usize) -> usize {
        PV_KEY_IMAGES + D * self.inputs + 2 * D * j
    }
}

/// The public values of a statement; None if its shape is out of range or a commitment, key image or root is not a
/// canonical digest (each u32 below p).
pub fn public_values(p: &TransferPublic) -> Option<Vec<F>> {
    Shape::new(p.key_images.len(), p.outputs.len())?;
    let shape = CANONICAL;
    let d = |b: &[u8; p2::BYTES]| p2::from_bytes(b).map(|d| d.map(F::from_u32));
    let mut pv = Vec::with_capacity(shape.num_public());
    pv.extend(d(&p.pq_root)?);
    pv.extend(p2::limbs(p.fee)[..4].iter().map(|&x| F::from_u32(x)));
    for i in 0..NOTES_LIMBS {
        pv.push(F::from_u32(u16::from_le_bytes([p.notes_hash[2 * i], p.notes_hash[2 * i + 1]]) as u32));
    }
    for ki in &p.key_images {
        pv.extend(d(ki)?);
    }
    pv.extend(core::iter::repeat_n(F::ZERO, D * (shape.inputs - p.key_images.len())));
    for (owner, amount) in &p.outputs {
        pv.extend(d(amount)?);
        pv.extend(d(owner)?);
    }
    pv.extend(core::iter::repeat_n(F::ZERO, 2 * D * (shape.outputs - p.outputs.len())));
    for i in 0..shape.inputs {
        pv.push(F::from_bool(i < p.key_images.len()));
    }
    for j in 0..shape.outputs {
        pv.push(F::from_bool(j < p.outputs.len()));
    }
    Some(pv)
}

/// The private witness of one input.
#[derive(Clone)]
pub struct Input {
    pub spend_key: [u8; p2::BYTES],
    pub image_key: [u8; p2::BYTES],
    pub rho: [u8; p2::BYTES],
    pub amount: u64,
    pub randomness: [u8; p2::BYTES],
    pub leaf_index: u32,
    pub path: Vec<[u8; p2::BYTES]>,
}

#[derive(Clone)]
pub struct Output {
    pub owner_commitment: [u8; p2::BYTES],
    pub amount: u64,
    pub randomness: [u8; p2::BYTES],
}

/// A transfer: its witness and the parts of its statement (root, fee, notes hash) the witness does not give.
#[derive(Clone)]
pub struct Transfer {
    pub pq_root: [u8; p2::BYTES],
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub notes_hash: [u8; p2::BYTES],
}

fn r(b: &[u8; p2::BYTES]) -> p2::Digest {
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
            key_images: self.inputs.iter().map(|i| p2::to_bytes(&p2::key_image(&r(&i.image_key), i.leaf_index))).collect(),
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
    /// The witness with disabled slots filled in (zero keys and paths, zero amounts), in the canonical shape.
    fn padded(&self) -> Transfer {
        let mut t = self.clone();
        let z = [0; p2::BYTES];
        let dummy_in = Input { spend_key: z, image_key: z, rho: z, amount: 0, randomness: z, leaf_index: 0, path: Vec::new() };
        t.inputs.resize(MAX_INPUTS, dummy_in);
        t.outputs.resize(MAX_OUTPUTS, Output { owner_commitment: z, amount: 0, randomness: z });
        t
    }

    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        self.shape().expect("1 to 4 inputs, 1 to 16 outputs");
        let full = self.padded();
        let shape = CANONICAL;
        let this = &full;
        // two rows a permutation
        let logical = rows / 2;
        assert!(logical >= shape.used_rows() && rows.is_power_of_two());
        const Z: p2::Digest = [0; D];
        const Z7: [u32; 7] = [0; 7];

        let mut inputs: Vec<[F; W]> = Vec::with_capacity(rows);
        let mut owners = Vec::new();
        for i in &this.inputs {
            let (k, g) = (r(&i.spend_key), r(&i.image_key));
            let apk = p2::apk(&k, &g);
            let owner = p2::owner_commitment(&apk, &r(&i.rho));
            let amount_c = p2::amount_commitment(i.amount, &r(&i.randomness));
            inputs.push(state(p2::TAG_APK, &k, &g, &Z7));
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
            inputs.push(state(p2::TAG_KEY_IMAGE, &g, &Z, &c));
            for _ in 0..3 {
                inputs.push([F::ZERO; W]);
            }
            owners.push(owner);
        }
        for o in &this.outputs {
            inputs.push(state(p2::TAG_AMOUNT, &r(&o.randomness), &Z, &p2::limbs(o.amount)));
            for _ in 0..3 {
                inputs.push([F::ZERO; W]);
            }
        }
        while inputs.len() < logical {
            inputs.push([F::ZERO; W]);
        }

        let mut values = vec![F::ZERO; rows * WIDTH];
        let (mut idx_lo, mut idx_hi) = (0u32, 0u32);
        let mut saved = Z;
        let (mut k, mut g) = (Z, Z);
        let mut acc = [0i64; 4];
        let mut q = [0u32; 3];
        let mut carries = [0i64; 3];
        let bal = shape.balance_row();
        for row in 0..logical {
            let mut va = vec![F::ZERO; WIDTH];
            let v = &mut va[..];
            let in_block = row < ROWS_PER_INPUT * shape.inputs;
            let (input, at) = (row / ROWS_PER_INPUT, row % ROWS_PER_INPUT);
            if in_block && at == B_APK {
                k = r(&this.inputs[input].spend_key);
                g = r(&this.inputs[input].image_key);
                idx_lo = 0;
                idx_hi = 0;
            }
            if in_block && (B_NODE..B_NODE + DEPTH).contains(&at) {
                let level = at - B_NODE;
                let bit = (this.inputs[input].leaf_index >> level) & 1;
                v[C_BIT] = F::from_u32(bit);
                if level < 16 {
                    idx_lo += bit << level;
                } else {
                    idx_hi += bit << (level - 16);
                }
            }
            for t in 0..D {
                v[C_K + t] = F::from_u32(k[t]);
                v[C_G + t] = F::from_u32(g[t]);
                v[C_SAVED + t] = F::from_u32(saved[t]);
            }
            v[C_IDX_LO] = F::from_u32(idx_lo);
            v[C_IDX_HI] = F::from_u32(idx_hi);
            for j in 0..4 {
                v[C_ACC + j] = F::from_i64(acc[j]);
            }
            let out = row >= shape.out_row(0) && row < bal;
            let amount = if in_block && at == B_AMOUNT {
                Some((this.inputs[input].amount, 1))
            } else if out && (row - shape.out_row(0)) % 4 == 0 {
                Some((this.outputs[(row - shape.out_row(0)) / 4].amount, -1))
            } else {
                None
            };
            let limb_row = (in_block && at >= B_LIMB) || (out && (row - shape.out_row(0)) % 4 != 0);
            let mut bits = None;
            if let Some((a, sign)) = amount {
                let l = p2::limbs(a);
                q = [l[1], l[2], l[3]];
                bits = Some(l[0] as u64);
                for (j, x) in acc.iter_mut().enumerate() {
                    *x += sign * l[j] as i64;
                }
            } else if limb_row {
                bits = Some(q[0] as u64);
            }
            if row == bal {
                // carries of (inputs - outputs - fee) by 16-bit limbs, one a row, each stored as carry + 32
                let mut carry = 0i64;
                for j in 0..3 {
                    let d = acc[j] - ((this.fee >> (16 * j)) & 0xffff) as i64 + carry;
                    carry = d.div_euclid(1 << 16);
                    carries[j] = carry;
                }
            }
            if row >= bal && row < bal + 3 {
                bits = Some((carries[row - bal] + 32).clamp(0, 63) as u64);
            }
            if let Some(b) = bits {
                for t in 0..16 {
                    v[C_BITS + t] = F::from_u64((b >> t) & 1);
                }
            }
            for t in 0..3 {
                v[C_Q + t] = F::from_u32(q[t]);
            }
            // the limbs move up one place after the first and second limb rows
            let shift = (in_block && (at == B_LIMB || at == B_LIMB + 1)) || (out && matches!((row - shape.out_row(0)) % 4, 1 | 2));
            if shift {
                q = [q[1], q[2], q[2]];
            }
            if in_block && at == B_OWNER {
                saved = owners[input];
            }
            // both rows of the permutation carry the other columns; the second has the amounts after this one
            let (pa, pb) = permutation_rows(inputs[row]);
            let a = &mut values[2 * row * WIDTH..(2 * row + 1) * WIDTH];
            a.copy_from_slice(&va);
            a[..P2W].copy_from_slice(&pa);
            let b = &mut values[(2 * row + 1) * WIDTH..(2 * row + 2) * WIDTH];
            b.copy_from_slice(&va);
            b[..P2W].copy_from_slice(&pb);
            for j in 0..4 {
                b[C_ACC + j] = F::from_i64(acc[j]);
            }
        }
        RowMajorMatrix::new(values, WIDTH)
    }
}

pub struct TransferAir {
    pub shape: Shape,
    pub log_rows: usize,
}

impl TransferAir {
    /// The AIR, on 2^log_rows rows; None: the fewest a zero-knowledge proof at 128 bits can use (at least 256: the
    /// hiding salt must stay below what 56 queries open). Every transfer uses the canonical shape, whatever `_shape`.
    pub fn new(_shape: Shape, log_rows: Option<usize>) -> Self {
        let shape = CANONICAL;
        let need = (2 * shape.used_rows()).next_power_of_two().trailing_zeros() as usize;
        let log_rows = log_rows.unwrap_or(need.max(8)).max(need);
        Self { shape, log_rows }
    }

    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }

    // then one column per input slot, 1 on all of its rows
    fn s_slot(&self, i: usize) -> usize {
        S_TARGETS + self.shape.inputs + self.shape.outputs + i
    }

    // then the phase: 1 on a permutation's first row, 0 on its second
    fn s_phase(&self) -> usize {
        S_TARGETS + 2 * self.shape.inputs + self.shape.outputs
    }

    fn pre_width(&self) -> usize {
        self.s_phase() + 1
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        // the schedule of each permutation first, then each column on the row (or rows) its constraints read
        let (rows, pw, shape) = (self.rows() / 2, self.pre_width(), self.shape);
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
            for l in 0..3 {
                set(base + B_LIMB + l, S_LIMB, F::ONE);
            }
            set(base + B_LIMB, S_SHIFT, F::ONE);
            set(base + B_LIMB + 1, S_SHIFT, F::ONE);
            for at in 0..ROWS_PER_INPUT {
                set(base + at, self.s_slot(i), F::ONE);
            }
        }
        for j in 0..shape.outputs {
            let row = shape.out_row(j);
            set(row, S_AMOUNT, F::ONE);
            set(row, S_SIGN, F::NEG_ONE);
            set(row, S_TAG, F::from_u32(p2::TAG_AMOUNT));
            set(row, S_TARGETS + shape.inputs + j, F::ONE);
            for l in 1..4 {
                set(row + l, S_LIMB, F::ONE);
            }
            set(row + 1, S_SHIFT, F::ONE);
            set(row + 2, S_SHIFT, F::ONE);
        }
        let bal = shape.balance_row();
        set(bal, S_BAL0, F::ONE);
        set(bal + 1, S_BAL1, F::ONE);
        set(bal + 2, S_BAL2, F::ONE);
        for row in 0..rows - 1 {
            for (n, c) in [(N_APK, S_APK), (N_OWNER, S_OWNER), (N_LEAF, S_LEAF), (N_NODE, S_NODE), (N_AMOUNT, S_AMOUNT)] {
                v[row * pw + n] = v[(row + 1) * pw + c];
            }
        }
        // first row: what reads the permutation's input; second: what reads its output or the next permutation
        let first = [S_APK, S_OWNER, S_AMOUNT, S_LEAF, S_NODE, S_KEY_IMAGE, S_SIGN, S_TAG, S_LIMB];
        let second =
            [S_ROOT, S_SAVE, N_APK, N_OWNER, N_LEAF, N_NODE, N_POW_LO, N_POW_HI, S_SHIFT, N_AMOUNT, S_BAL0, S_BAL1, S_BAL2];
        let mut out = vec![F::ZERO; 2 * rows * pw];
        for row in 0..rows {
            let src = &v[row * pw..(row + 1) * pw];
            for h in 0..2 {
                let dst = &mut out[(2 * row + h) * pw..(2 * row + h + 1) * pw];
                dst.copy_from_slice(src);
                for &c in if h == 0 { &second[..] } else { &first[..] } {
                    dst[c] = F::ZERO;
                }
                dst[self.s_phase()] = F::from_bool(h == 0);
            }
        }
        Some(RowMajorMatrix::new(out, pw))
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        self.shape.num_public()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let shape = self.shape;
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre = builder.preprocessed().clone();
        let s: Vec<AB::Var> = pre.current_slice().to_vec();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();

        let inp: Vec<AB::Expr> = local[P_IN..P_IN + W].iter().map(|&x| x.into()).collect();
        let inp_next: Vec<AB::Expr> = next[P_IN..P_IN + W].iter().map(|&x| x.into()).collect();
        let out: Vec<AB::Expr> = local[P_OUT..P_OUT + D].iter().map(|&x| x.into()).collect();
        let col = |c: usize| -> AB::Expr { local[c].into() };
        let col_next = |c: usize| -> AB::Expr { next[c].into() };
        let sel = |c: usize| -> AB::Expr { s[c].into() };

        // Poseidon2 over two rows. The phase is 1 on a permutation's first row, which is never the last row, so the
        // link to its second row needs no transition gate. Each round's constraint is degree 3, 4 with the phase.
        let first = sel(self.s_phase());
        let second = AB::Expr::ONE - first.clone();
        {
            let full = |state: &mut [AB::Expr; W], at: usize, rc: &[F; W], gate: &AB::Expr, b: &mut AB| {
                for i in 0..W {
                    state[i] = (state[i].clone() + rc[i]).cube();
                }
                Linear::external_linear_layer(state);
                for i in 0..W {
                    let post: AB::Expr = local[at + i].into();
                    b.assert_zero(gate.clone() * (state[i].clone() - post.clone()));
                    state[i] = post;
                }
            };
            let partial = |state: &mut [AB::Expr; W], at: usize, rc: F, gate: &AB::Expr, b: &mut AB| {
                let post: AB::Expr = local[at].into();
                b.assert_zero(gate.clone() * ((state[0].clone() + rc).cube() - post.clone()));
                state[0] = post;
                Linear::internal_linear_layer(state);
            };
            // first row: the input, four full rounds, 16 partial rounds; the second row starts from the result
            let mut st: [AB::Expr; W] = core::array::from_fn(|i| inp[i].clone());
            Linear::external_linear_layer(&mut st);
            for r in 0..HALF_FULL {
                full(&mut st, P_FULL + r * W, &KOALABEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL[r], &first, builder);
            }
            for r in 0..SPLIT {
                partial(&mut st, P_PART + r, KOALABEAR_POSEIDON2_RC_32_INTERNAL[r], &first, builder);
            }
            for i in 0..W {
                builder.assert_zero(first.clone() * (inp_next[i].clone() - st[i].clone()));
            }
            // second row: 15 partial rounds, four full rounds
            let mut st: [AB::Expr; W] = core::array::from_fn(|i| inp[i].clone());
            for r in SPLIT..PARTIAL {
                partial(&mut st, P_PART + r - SPLIT, KOALABEAR_POSEIDON2_RC_32_INTERNAL[r], &second, builder);
            }
            for r in 0..HALF_FULL {
                full(&mut st, P_FULL + r * W, &KOALABEAR_POSEIDON2_RC_32_EXTERNAL_FINAL[r], &second, builder);
            }
        }
        // a permutation's two rows hold the same bits (the other columns are tied by the transitions below)
        builder.assert_zero(first.clone() * (col_next(C_BIT) - col(C_BIT)));
        for b in 0..16 {
            builder.assert_zero(first.clone() * (col_next(C_BITS + b) - col(C_BITS + b)));
        }

        // the schedule's tag, so the kinds of hash never collide
        builder.assert_zero(first.clone() * (inp[TAG].clone() - sel(S_TAG)));

        // booleans
        builder.assert_bool(col(C_BIT));
        for b in 0..16 {
            builder.assert_bool(col(C_BITS + b));
        }

        // accumulators start at zero
        for j in 0..4 {
            builder.when_first_row().assert_zero(col(C_ACC + j));
        }
        builder.when_first_row().assert_zero(col(C_IDX_LO));
        builder.when_first_row().assert_zero(col(C_IDX_HI));

        // apk = H(kps, kgi); unused inputs are zero
        for i in 0..D {
            builder.when(sel(S_APK)).assert_eq(inp[i].clone(), col(C_K + i));
            builder.when(sel(S_APK)).assert_eq(inp[B0 + i].clone(), col(C_G + i));
        }
        for i in C0..TAG {
            for z in [S_APK, S_OWNER, S_LEAF, S_NODE] {
                builder.when(sel(z)).assert_zero(inp[i].clone());
            }
        }
        // amount commitments: b is zero, c holds 4 limbs of 16 bits: limb 0 checked here, limbs 1 to 3 kept for the
        // limb rows that follow
        for i in 0..D {
            builder.when(sel(S_AMOUNT)).assert_zero(inp[B0 + i].clone());
        }
        let mut bits16 = AB::Expr::ZERO;
        for t in 0..16 {
            bits16 += col(C_BITS + t) * F::from_u32(1 << t);
        }
        builder.when(sel(S_AMOUNT)).assert_eq(inp[C0].clone(), bits16.clone());
        for j in 0..3 {
            builder.when(sel(S_AMOUNT)).assert_eq(inp[C0 + 1 + j].clone(), col(C_Q + j));
        }
        builder.when(sel(S_LIMB)).assert_eq(col(C_Q), bits16);
        for i in C0 + 4..TAG {
            builder.when(sel(S_AMOUNT)).assert_zero(inp[i].clone());
        }
        // key image = H(kgi, leaf index), the index that the Merkle path's bits make
        for i in 0..D {
            builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[i].clone(), col(C_G + i));
            builder.when(sel(S_KEY_IMAGE)).assert_zero(inp[B0 + i].clone());
        }
        builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[C0].clone(), col(C_IDX_LO));
        builder.when(sel(S_KEY_IMAGE)).assert_eq(inp[C0 + 1].clone(), col(C_IDX_HI));
        for i in C0 + 2..TAG {
            builder.when(sel(S_KEY_IMAGE)).assert_zero(inp[i].clone());
        }

        // enable bits: booleans, enabled slots first, at least one input and one output (public values only)
        let one = AB::Expr::ONE;
        let en_in = |i: usize| pv[shape.pv_enable_in(i)].clone();
        let en_out = |j: usize| pv[shape.pv_enable_out(j)].clone();
        {
            let mut f = builder.when_first_row();
            for i in 0..shape.inputs {
                f.assert_bool(en_in(i));
                if i > 0 {
                    f.assert_zero(en_in(i) * (one.clone() - en_in(i - 1)));
                }
                // a disabled input's key image is zero
                for t in 0..D {
                    f.assert_zero((one.clone() - en_in(i)) * pv[PV_KEY_IMAGES + D * i + t].clone());
                }
            }
            for j in 0..shape.outputs {
                f.assert_bool(en_out(j));
                if j > 0 {
                    f.assert_zero(en_out(j) * (one.clone() - en_out(j - 1)));
                }
                // a disabled output's amount and owner commitments are zero
                for t in 0..2 * D {
                    f.assert_zero((one.clone() - en_out(j)) * pv[shape.pv_amount_commitment(j) + t].clone());
                }
            }
            f.assert_one(en_in(0));
            f.assert_one(en_out(0));
        }

        // public values: every enabled input's root; each enabled key image and amount commitment out on its row
        for t in 0..D {
            for i in 0..shape.inputs {
                builder
                    .assert_zero(sel(S_ROOT) * sel(self.s_slot(i)) * en_in(i) * (out[t].clone() - pv[PV_ROOT + t].clone()));
                builder
                    .when(sel(S_TARGETS + i))
                    .assert_zero(second.clone() * en_in(i) * (out[t].clone() - pv[PV_KEY_IMAGES + D * i + t].clone()));
            }
            for j in 0..shape.outputs {
                builder
                    .when(sel(S_TARGETS + shape.inputs + j))
                    .assert_zero(second.clone() * en_out(j) * (out[t].clone() - pv[shape.pv_amount_commitment(j) + t].clone()));
            }
        }
        // a disabled slot moves no amount: its amount limbs are zero
        for l in 0..4 {
            for i in 0..shape.inputs {
                builder.assert_zero(sel(S_AMOUNT) * sel(self.s_slot(i)) * (one.clone() - en_in(i)) * inp[C0 + l].clone());
            }
            for j in 0..shape.outputs {
                builder
                    .when(sel(S_TARGETS + shape.inputs + j))
                    .assert_zero(first.clone() * (one.clone() - en_out(j)) * inp[C0 + l].clone());
            }
        }

        // balance: inputs - outputs - fee = 0, limb by limb, one carry a row (carry = 6 bits - 32)
        let carry = |next_row: bool| -> AB::Expr {
            let mut c = AB::Expr::ZERO;
            for t in 0..CARRY_BITS {
                c += if next_row { col_next(C_BITS + t) } else { col(C_BITS + t) } * F::from_u32(1 << t);
            }
            c - AB::Expr::from(F::from_u32(32))
        };
        let base = F::from_u32(1 << 16);
        // ACC is the same on the 3 balance rows
        let d = |j: usize| -> AB::Expr { col(C_ACC + j) - pv[PV_FEE + j].clone() };
        builder.when(sel(S_BAL0)).assert_eq(d(0), carry(false) * base);
        builder.when(sel(S_BAL2)).assert_zero(d(3) + carry(false));

        // a node takes the row above as its left (bit 0) or right (bit 1) child; N_NODE is zero on the last row, so
        // this needs no transition gate (which would raise its degree to 4, and double the quotient)
        for i in 0..D {
            let (a, b) = (inp_next[i].clone(), inp_next[B0 + i].clone());
            builder.assert_zero(sel(N_NODE) * (a.clone() - out[i].clone() + col_next(C_BIT) * (b - a)));
        }

        // from one row to the next
        let mut t = builder.when_transition();
        let keep = AB::Expr::ONE - sel(N_APK);
        for i in 0..D {
            // one kps and one kgi in each input's block
            t.assert_zero(keep.clone() * (col_next(C_K + i) - col(C_K + i)));
            t.assert_zero(keep.clone() * (col_next(C_G + i) - col(C_G + i)));
            // the saved digest (the owner commitment)
            t.assert_eq(col_next(C_SAVED + i), col(C_SAVED + i) + sel(S_SAVE) * (out[i].clone() - col(C_SAVED + i)));
            // owner commitment of apk; leaf of (saved owner, amount commitment)
            t.assert_zero(sel(N_OWNER) * (inp_next[i].clone() - out[i].clone()));
            t.assert_zero(sel(N_LEAF) * (inp_next[i].clone() - col(C_SAVED + i)));
            t.assert_zero(sel(N_LEAF) * (inp_next[B0 + i].clone() - out[i].clone()));
        }
        // the leaf index from the path's bits, from zero at each input
        t.assert_eq(col_next(C_IDX_LO), keep.clone() * col(C_IDX_LO) + sel(N_POW_LO) * col_next(C_BIT));
        t.assert_eq(col_next(C_IDX_HI), keep * col(C_IDX_HI) + sel(N_POW_HI) * col_next(C_BIT));
        // amounts in minus amounts out, by limb
        for j in 0..4 {
            t.assert_eq(col_next(C_ACC + j), col(C_ACC + j) + sel(S_SIGN) * inp[C0 + j].clone());
        }
        // the kept limbs: unchanged, or moved up one place, until the next amount row sets them
        // (a shift row is never followed by an amount row)
        let free = AB::Expr::ONE - sel(N_AMOUNT);
        let still = free.clone() - sel(S_SHIFT);
        for j in 0..2 {
            t.assert_zero(still.clone() * (col_next(C_Q + j) - col(C_Q + j)));
            t.assert_zero(sel(S_SHIFT) * (col_next(C_Q + j) - col(C_Q + j + 1)));
        }
        t.assert_zero(free * (col_next(C_Q + 2) - col(C_Q + 2)));
        // the carries of limbs 1 and 2
        t.assert_zero(sel(S_BAL0) * (d(1) + carry(false) - carry(true) * base));
        t.assert_zero(sel(S_BAL1) * (d(2) + carry(false) - carry(true) * base));
    }
}
