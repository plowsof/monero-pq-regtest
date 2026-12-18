//! The transfer relation with BLAKE2s-256 in place of Poseidon2, to measure what that hash costs in a real proof.
//! Same statement shape as the Poseidon2 AIR (canonical 4 input slots, 16 output slots, enable bits, root, fee,
//! notes hash, key images, output commitments) and the same relation:
//! apk = H(APK; kps, kgi), owner = H(OWNER; apk, rho), amount = H(AMOUNT; r, 0, amount), leaf = H(LEAF; owner,
//! amount), 32 Merkle levels H(NODE; left, right) up to the root, key image = H(KEY_IMAGE; kgi, 0, leaf index), and
//! inputs = outputs + fee.
//!
//! Each `H(tag; a, b, c)` is one BLAKE2s-256 hash of the 64-byte message `a || b` (two 32-byte digests), with the
//! salt (tag, c0) and the personalization (c1, c2): standard BLAKE2s parameters, one compression. One hash a row:
//! the row is a whole compression (pq-blake2s-air, 12,560 columns) and the relation's own columns. A 64-bit amount is
//! two 32-bit words of the salt, so it is range-checked by the hash's own bits. 167 hashes, 256 rows.
//!
//! Digests and public values are 16 limbs of 16 bits.

use core::borrow::{Borrow, BorrowMut};

use p3_air::utils::pack_bits_le;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use pq_blake2s_air::{compress, generate_trace_rows_for_perm, iv, Blake2sAir, Blake2sCols, NUM_BLAKE2S_COLS};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::F;

pub type Digest = [u32; 8];
const L: usize = 16; // limbs in a digest
const NB: usize = NUM_BLAKE2S_COLS;
pub const DEPTH: usize = 32;
pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 16;
const ROWS_PER_INPUT: usize = 5 + DEPTH;
const USED_ROWS: usize = ROWS_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS + 3;

/// t0 = 64 bytes, t1 = 0, f0 = last block, f1 = 0
const TF: [u32; 4] = [64, 0, u32::MAX, 0];
/// BLAKE2s parameter word 0: 32-byte digest, no key, fanout 1, depth 1
const PARAM0: u32 = 0x0101_0020;

pub const TAG_APK: u32 = 1;
pub const TAG_OWNER: u32 = 2;
pub const TAG_AMOUNT: u32 = 3;
pub const TAG_LEAF: u32 = 4;
pub const TAG_NODE: u32 = 5;
pub const TAG_KEY_IMAGE: u32 = 6;

// row offsets in an input's block
const B_APK: usize = 0;
const B_OWNER: usize = 1;
const B_AMOUNT: usize = 2;
const B_LEAF: usize = 3;
const B_NODE: usize = 4;
const B_KEY_IMAGE: usize = 4 + DEPTH;

// main columns after the compression
const C_K: usize = NB;
const C_G: usize = C_K + L;
const C_BIT: usize = C_G + L;
const C_IDX_LO: usize = C_BIT + 1;
const C_IDX_HI: usize = C_IDX_LO + 1;
const C_SAVED: usize = C_IDX_HI + 1;
const C_ACC: usize = C_SAVED + L;
const C_CARRY: usize = C_ACC + 4;
const CARRY_BITS: usize = 6;
pub const WIDTH: usize = C_CARRY + CARRY_BITS;

// preprocessed columns
const S_APK: usize = 0;
const S_OWNER: usize = 1;
const S_AMOUNT: usize = 2;
const S_LEAF: usize = 3;
const S_NODE: usize = 4;
const S_KEY_IMAGE: usize = 5;
const S_SAVE: usize = 6;
const S_SIGN: usize = 7;
const S_TAG: usize = 8;
const N_APK: usize = 9;
const N_OWNER: usize = 10;
const N_LEAF: usize = 11;
const N_NODE: usize = 12;
const N_POW_LO: usize = 13;
const N_POW_HI: usize = 14;
const S_BAL0: usize = 15;
const S_BAL1: usize = 16;
const S_BAL2: usize = 17;
const S_TARGETS: usize = 18; // key image of input i, then amount commitment of output j
const S_ROOT: usize = S_TARGETS + MAX_INPUTS + MAX_OUTPUTS; // root row of input i
const S_AMT_IN: usize = S_ROOT + MAX_INPUTS; // amount row of input i
const PRE_WIDTH: usize = S_AMT_IN + MAX_INPUTS;

// public values
const PV_ROOT: usize = 0;
const PV_FEE: usize = L;
const PV_NOTES: usize = PV_FEE + 4;
const PV_KEY_IMAGES: usize = PV_NOTES + L;
const PV_OUTPUTS: usize = PV_KEY_IMAGES + L * MAX_INPUTS; // amount commitment, then owner commitment
const PV_EN_IN: usize = PV_OUTPUTS + 2 * L * MAX_OUTPUTS;
const PV_EN_OUT: usize = PV_EN_IN + MAX_INPUTS;
pub const NUM_PUBLIC: usize = PV_EN_OUT + MAX_OUTPUTS;

fn chain(tag: u32, c: [u32; 3]) -> Digest {
    let mut h: Digest = core::array::from_fn(iv);
    h[0] ^= PARAM0;
    h[4] ^= tag;
    h[5] ^= c[0];
    h[6] ^= c[1];
    h[7] ^= c[2];
    h
}

pub(crate) fn block(a: &Digest, b: &Digest) -> [u32; 16] {
    core::array::from_fn(|i| if i < 8 { a[i] } else { b[i - 8] })
}

/// `H(tag; a, b, c)`: BLAKE2s-256 of `a || b` with salt (tag, c0) and personalization (c1, c2).
pub fn hash(tag: u32, a: &Digest, b: &Digest, c: [u32; 3]) -> Digest {
    compress(&block(a, b), &chain(tag, c), TF)
}

pub fn limbs(d: &Digest) -> [F; L] {
    core::array::from_fn(|i| F::from_u32((d[i / 2] >> (16 * (i % 2))) & 0xffff))
}

#[derive(Clone)]
pub struct Input {
    pub spend_key: Digest,
    pub image_key: Digest,
    pub rho: Digest,
    pub amount: u64,
    pub randomness: Digest,
    pub leaf_index: u32,
    pub path: Vec<Digest>,
}

#[derive(Clone)]
pub struct Output {
    pub owner_commitment: Digest,
    pub amount: u64,
    pub randomness: Digest,
}

#[derive(Clone)]
pub struct Transfer {
    pub root: Digest,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub notes_hash: Digest,
}

pub(crate) fn amount_words(a: u64) -> [u32; 3] {
    [a as u32, (a >> 32) as u32, 0]
}

pub fn apk(k: &Digest, g: &Digest) -> Digest {
    hash(TAG_APK, k, g, [0; 3])
}
pub fn owner_commitment(apk: &Digest, rho: &Digest) -> Digest {
    hash(TAG_OWNER, apk, rho, [0; 3])
}
pub fn amount_commitment(amount: u64, r: &Digest) -> Digest {
    hash(TAG_AMOUNT, r, &[0; 8], amount_words(amount))
}
pub fn leaf(owner: &Digest, amount: &Digest) -> Digest {
    hash(TAG_LEAF, owner, amount, [0; 3])
}
pub fn key_image(g: &Digest, index: u32) -> Digest {
    hash(TAG_KEY_IMAGE, g, &[0; 8], [index, 0, 0])
}
pub fn root_of(leaf: Digest, index: u32, path: &[Digest]) -> Digest {
    let mut cur = leaf;
    for (level, sib) in path.iter().enumerate() {
        cur = if (index >> level) & 1 == 0 { hash(TAG_NODE, &cur, sib, [0; 3]) } else { hash(TAG_NODE, sib, &cur, [0; 3]) };
    }
    cur
}

/// A random transfer of `inputs` in, `outputs` out, that balances. The inputs sit at leaves 5, 7, ... of one tree
/// of 16 random leaves, above which the path has random siblings up to level 32.
pub fn sample(inputs: usize, outputs: usize, seed: u64) -> Transfer {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut d = || -> Digest { core::array::from_fn(|_| rng.random()) };
    let mut leaves: Vec<Digest> = (0..16).map(|_| d()).collect();
    let mut ins = Vec::new();
    for i in 0..inputs {
        let (k, g, rho, r) = (d(), d(), d(), d());
        let amount = 1_000_000_000_000 + i as u64 * 7_777;
        let index = 5 + 2 * i as u32;
        leaves[index as usize] = leaf(&owner_commitment(&apk(&k, &g), &rho), &amount_commitment(amount, &r));
        ins.push(Input { spend_key: k, image_key: g, rho, amount, randomness: r, leaf_index: index, path: Vec::new() });
    }
    let upper: Vec<Digest> = (4..DEPTH).map(|_| d()).collect();
    let mut levels = vec![leaves];
    for _ in 0..4 {
        let l = levels.last().unwrap();
        levels.push(l.chunks(2).map(|p| hash(TAG_NODE, &p[0], &p[1], [0; 3])).collect());
    }
    for i in ins.iter_mut() {
        i.path = (0..4).map(|lv| levels[lv][((i.leaf_index >> lv) ^ 1) as usize]).chain(upper.iter().copied()).collect();
    }
    let root = root_of(levels[0][ins[0].leaf_index as usize], ins[0].leaf_index, &ins[0].path);
    let total: u64 = ins.iter().map(|i| i.amount).sum();
    let fee = 10_000_000_000;
    let mut left = total - fee;
    let mut outs = Vec::new();
    for j in 0..outputs {
        let amount = if j + 1 == outputs { left } else { left / 3 };
        left -= amount;
        outs.push(Output { owner_commitment: d(), amount, randomness: d() });
    }
    Transfer { root, inputs: ins, outputs: outs, fee, notes_hash: d() }
}

impl Transfer {
    pub fn public_values(&self) -> Vec<F> {
        let mut pv = vec![F::ZERO; NUM_PUBLIC];
        pv[PV_ROOT..PV_ROOT + L].copy_from_slice(&limbs(&self.root));
        for j in 0..4 {
            pv[PV_FEE + j] = F::from_u64((self.fee >> (16 * j)) & 0xffff);
        }
        pv[PV_NOTES..PV_NOTES + L].copy_from_slice(&limbs(&self.notes_hash));
        for (i, inp) in self.inputs.iter().enumerate() {
            let ki = key_image(&inp.image_key, inp.leaf_index);
            pv[PV_KEY_IMAGES + L * i..PV_KEY_IMAGES + L * (i + 1)].copy_from_slice(&limbs(&ki));
            pv[PV_EN_IN + i] = F::ONE;
        }
        for (j, o) in self.outputs.iter().enumerate() {
            let at = PV_OUTPUTS + 2 * L * j;
            pv[at..at + L].copy_from_slice(&limbs(&amount_commitment(o.amount, &o.randomness)));
            pv[at + L..at + 2 * L].copy_from_slice(&limbs(&o.owner_commitment));
            pv[PV_EN_OUT + j] = F::ONE;
        }
        pv
    }

    pub(crate) fn padded(&self) -> Transfer {
        let mut t = self.clone();
        let z = [0; 8];
        t.inputs.resize(
            MAX_INPUTS,
            Input { spend_key: z, image_key: z, rho: z, amount: 0, randomness: z, leaf_index: 0, path: vec![z; DEPTH] },
        );
        t.outputs.resize(MAX_OUTPUTS, Output { owner_commitment: z, amount: 0, randomness: z });
        t
    }

    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        assert!(rows >= USED_ROWS && rows.is_power_of_two());
        let t = self.padded();
        let z = [0u32; 8];
        let mut hashes: Vec<(u32, Digest, Digest, [u32; 3])> = Vec::with_capacity(rows);
        let mut owners = Vec::new();
        for i in &t.inputs {
            let (k, g) = (i.spend_key, i.image_key);
            let a = apk(&k, &g);
            let owner = owner_commitment(&a, &i.rho);
            let amount_c = amount_commitment(i.amount, &i.randomness);
            hashes.push((TAG_APK, k, g, [0; 3]));
            hashes.push((TAG_OWNER, a, i.rho, [0; 3]));
            hashes.push((TAG_AMOUNT, i.randomness, z, amount_words(i.amount)));
            hashes.push((TAG_LEAF, owner, amount_c, [0; 3]));
            let mut cur = leaf(&owner, &amount_c);
            for level in 0..DEPTH {
                let sib = i.path[level];
                let (l, r) = if (i.leaf_index >> level) & 1 == 0 { (cur, sib) } else { (sib, cur) };
                hashes.push((TAG_NODE, l, r, [0; 3]));
                cur = hash(TAG_NODE, &l, &r, [0; 3]);
            }
            hashes.push((TAG_KEY_IMAGE, g, z, [i.leaf_index, 0, 0]));
            owners.push(owner);
        }
        for o in &t.outputs {
            hashes.push((TAG_AMOUNT, o.randomness, z, amount_words(o.amount)));
        }
        while hashes.len() < rows {
            hashes.push((0, z, z, [0; 3]));
        }

        let bal = ROWS_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS;
        let mut values = F::zero_vec(rows * WIDTH);
        let (mut k, mut g, mut saved) = (z, z, z);
        let (mut idx_lo, mut idx_hi) = (0u32, 0u32);
        let mut acc = [0i64; 4];
        let mut carries = [0i64; 3];
        for (row, &(tag, a, b, c)) in hashes.iter().enumerate() {
            let v = &mut values[row * WIDTH..(row + 1) * WIDTH];
            let cols: &mut Blake2sCols<F> = v[..NB].borrow_mut();
            generate_trace_rows_for_perm(cols, (block(&a, &b), chain(tag, c), TF));
            let in_block = row < ROWS_PER_INPUT * MAX_INPUTS;
            let (input, at) = (row / ROWS_PER_INPUT, row % ROWS_PER_INPUT);
            if in_block && at == B_APK {
                k = t.inputs[input].spend_key;
                g = t.inputs[input].image_key;
                idx_lo = 0;
                idx_hi = 0;
            }
            if in_block && (B_NODE..B_NODE + DEPTH).contains(&at) {
                let level = at - B_NODE;
                let bit = (t.inputs[input].leaf_index >> level) & 1;
                v[C_BIT] = F::from_u32(bit);
                if level < 16 {
                    idx_lo += bit << level;
                } else {
                    idx_hi += bit << (level - 16);
                }
            }
            v[C_K..C_K + L].copy_from_slice(&limbs(&k));
            v[C_G..C_G + L].copy_from_slice(&limbs(&g));
            v[C_SAVED..C_SAVED + L].copy_from_slice(&limbs(&saved));
            v[C_IDX_LO] = F::from_u32(idx_lo);
            v[C_IDX_HI] = F::from_u32(idx_hi);
            for j in 0..4 {
                v[C_ACC + j] = F::from_i64(acc[j]);
            }
            let amount = if in_block && at == B_AMOUNT {
                Some((t.inputs[input].amount, 1))
            } else if !in_block && row < bal {
                Some((t.outputs[row - ROWS_PER_INPUT * MAX_INPUTS].amount, -1))
            } else {
                None
            };
            if let Some((am, sign)) = amount {
                for (j, x) in acc.iter_mut().enumerate() {
                    *x += sign * ((am >> (16 * j)) & 0xffff) as i64;
                }
            }
            if row == bal {
                let mut carry = 0i64;
                for j in 0..3 {
                    let d = acc[j] - ((self.fee >> (16 * j)) & 0xffff) as i64 + carry;
                    carry = d.div_euclid(1 << 16);
                    carries[j] = carry;
                }
            }
            if row >= bal && row < bal + 3 {
                let cb = (carries[row - bal] + 32).clamp(0, 63) as u64;
                for bit in 0..CARRY_BITS {
                    v[C_CARRY + bit] = F::from_u64((cb >> bit) & 1);
                }
            }
            if in_block && at == B_OWNER {
                saved = owners[input];
            }
        }
        RowMajorMatrix::new(values, WIDTH)
    }
}

pub struct Blake2sTransferAir {
    pub log_rows: usize,
}

impl Blake2sTransferAir {
    pub fn new() -> Self {
        Self { log_rows: USED_ROWS.next_power_of_two().trailing_zeros() as usize }
    }
    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }
}

impl Default for Blake2sTransferAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for Blake2sTransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let (rows, pw) = (self.rows(), PRE_WIDTH);
        let mut v = F::zero_vec(rows * pw);
        let mut set = |row: usize, c: usize, x: F| v[row * pw + c] = x;
        for i in 0..MAX_INPUTS {
            let base = i * ROWS_PER_INPUT;
            set(base + B_APK, S_APK, F::ONE);
            set(base + B_APK, S_TAG, F::from_u32(TAG_APK));
            set(base + B_OWNER, S_OWNER, F::ONE);
            set(base + B_OWNER, S_SAVE, F::ONE);
            set(base + B_OWNER, S_TAG, F::from_u32(TAG_OWNER));
            set(base + B_AMOUNT, S_AMOUNT, F::ONE);
            set(base + B_AMOUNT, S_SIGN, F::ONE);
            set(base + B_AMOUNT, S_AMT_IN + i, F::ONE);
            set(base + B_AMOUNT, S_TAG, F::from_u32(TAG_AMOUNT));
            set(base + B_LEAF, S_LEAF, F::ONE);
            set(base + B_LEAF, S_TAG, F::from_u32(TAG_LEAF));
            for level in 0..DEPTH {
                let row = base + B_NODE + level;
                set(row, S_NODE, F::ONE);
                set(row, S_TAG, F::from_u32(TAG_NODE));
                if level < 16 {
                    set(row - 1, N_POW_LO, F::from_u32(1 << level));
                } else {
                    set(row - 1, N_POW_HI, F::from_u32(1 << (level - 16)));
                }
            }
            set(base + B_NODE + DEPTH - 1, S_ROOT + i, F::ONE);
            set(base + B_KEY_IMAGE, S_KEY_IMAGE, F::ONE);
            set(base + B_KEY_IMAGE, S_TAG, F::from_u32(TAG_KEY_IMAGE));
            set(base + B_KEY_IMAGE, S_TARGETS + i, F::ONE);
        }
        for j in 0..MAX_OUTPUTS {
            let row = ROWS_PER_INPUT * MAX_INPUTS + j;
            set(row, S_AMOUNT, F::ONE);
            set(row, S_SIGN, F::NEG_ONE);
            set(row, S_TAG, F::from_u32(TAG_AMOUNT));
            set(row, S_TARGETS + MAX_INPUTS + j, F::ONE);
        }
        let bal = ROWS_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS;
        set(bal, S_BAL0, F::ONE);
        set(bal + 1, S_BAL1, F::ONE);
        set(bal + 2, S_BAL2, F::ONE);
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
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

fn bits_of(x: u32) -> [bool; 32] {
    core::array::from_fn(|j| (x >> j) & 1 == 1)
}

impl<AB: AirBuilder<F = F>> Air<AB> for Blake2sTransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_row: Vec<AB::Var> = main.current_slice().to_vec();
        let next_row: Vec<AB::Var> = main.next_slice().to_vec();
        let pre = builder.preprocessed().clone();
        let s: Vec<AB::Var> = pre.current_slice().to_vec();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let local: &Blake2sCols<AB::Var> = local_row[..NB].borrow();
        let next: &Blake2sCols<AB::Var> = next_row[..NB].borrow();

        Blake2sAir {}.eval_compression(builder, local);

        let col = |c: usize| -> AB::Expr { local_row[c].into() };
        let col_next = |c: usize| -> AB::Expr { next_row[c].into() };
        let sel = |c: usize| -> AB::Expr { s[c].into() };
        let half = |bits: &[AB::Var; 32], h: usize| -> AB::Expr { pack_bits_le(bits[16 * h..16 * h + 16].iter().copied()) };
        // limb i of a, b and the output digest, on a row's compression
        let in_a = |c: &Blake2sCols<AB::Var>, i: usize| half(&c.inputs[i / 2], i % 2);
        let in_b = |c: &Blake2sCols<AB::Var>, i: usize| half(&c.inputs[8 + i / 2], i % 2);
        let out = |i: usize| {
            let w = i / 2;
            half(if w < 4 { &local.outputs[2][w] } else { &local.outputs[3][w - 4] }, i % 2)
        };
        // word k of the salt and personalization (tag, c0, c1, c2): h[4 + k] xor IV[4 + k], limb h
        let param = |k: usize, h: usize| -> AB::Expr {
            let c = iv(4 + k);
            let bits = &local.chaining_values[1][k];
            (0..16).rev().fold(AB::Expr::ZERO, |acc, j| {
                let b: AB::Expr = bits[16 * h + j].into();
                let v = if (c >> (16 * h + j)) & 1 == 1 { AB::Expr::ONE - b } else { b };
                acc.double() + v
            })
        };

        // the fixed parameters: h[0..4] = IV xor param word 0, and t, f
        let h0: [u32; 4] = [iv(0) ^ PARAM0, iv(1), iv(2), iv(3)];
        for (w, &x) in h0.iter().enumerate() {
            for (j, bit) in bits_of(x).iter().enumerate() {
                builder.assert_eq(local.chaining_values[0][w][j], AB::Expr::from_bool(*bit));
            }
        }
        for (w, &x) in TF.iter().enumerate() {
            for (j, bit) in bits_of(x).iter().enumerate() {
                builder.assert_eq(local.counter_flags[w][j], AB::Expr::from_bool(*bit));
            }
        }
        // the schedule's tag, so the kinds of hash never collide
        builder.assert_eq(param(0, 0), sel(S_TAG));
        builder.assert_zero(param(0, 1));
        // c is zero except for amounts (c0, c1) and the key image (c0)
        for k in 1..4 {
            for h in 0..2 {
                for z in [S_APK, S_OWNER, S_LEAF, S_NODE] {
                    builder.when(sel(z)).assert_zero(param(k, h));
                }
            }
        }
        for h in 0..2 {
            builder.when(sel(S_AMOUNT)).assert_zero(param(3, h));
            builder.when(sel(S_KEY_IMAGE)).assert_zero(param(2, h));
            builder.when(sel(S_KEY_IMAGE)).assert_zero(param(3, h));
        }
        let amount_limb = |j: usize| param(1 + j / 2, j % 2);

        builder.assert_bool(col(C_BIT));
        for b in 0..CARRY_BITS {
            builder.assert_bool(col(C_CARRY + b));
        }
        for j in 0..4 {
            builder.when_first_row().assert_zero(col(C_ACC + j));
        }
        builder.when_first_row().assert_zero(col(C_IDX_LO));
        builder.when_first_row().assert_zero(col(C_IDX_HI));

        for i in 0..L {
            // apk = H(kps, kgi)
            builder.when(sel(S_APK)).assert_eq(in_a(local, i), col(C_K + i));
            builder.when(sel(S_APK)).assert_eq(in_b(local, i), col(C_G + i));
            // amount and key image: b is zero; key image of kgi
            builder.when(sel(S_AMOUNT)).assert_zero(in_b(local, i));
            builder.when(sel(S_KEY_IMAGE)).assert_eq(in_a(local, i), col(C_G + i));
            builder.when(sel(S_KEY_IMAGE)).assert_zero(in_b(local, i));
        }
        builder.when(sel(S_KEY_IMAGE)).assert_eq(param(1, 0), col(C_IDX_LO));
        builder.when(sel(S_KEY_IMAGE)).assert_eq(param(1, 1), col(C_IDX_HI));

        // enable bits
        let one = AB::Expr::ONE;
        let en_in = |i: usize| pv[PV_EN_IN + i].clone();
        let en_out = |j: usize| pv[PV_EN_OUT + j].clone();
        {
            let mut f = builder.when_first_row();
            for i in 0..MAX_INPUTS {
                f.assert_bool(en_in(i));
                if i > 0 {
                    f.assert_zero(en_in(i) * (one.clone() - en_in(i - 1)));
                }
                for t in 0..L {
                    f.assert_zero((one.clone() - en_in(i)) * pv[PV_KEY_IMAGES + L * i + t].clone());
                }
            }
            for j in 0..MAX_OUTPUTS {
                f.assert_bool(en_out(j));
                if j > 0 {
                    f.assert_zero(en_out(j) * (one.clone() - en_out(j - 1)));
                }
                for t in 0..2 * L {
                    f.assert_zero((one.clone() - en_out(j)) * pv[PV_OUTPUTS + 2 * L * j + t].clone());
                }
            }
            f.assert_one(en_in(0));
            f.assert_one(en_out(0));
        }

        // public values on their rows
        for t in 0..L {
            for i in 0..MAX_INPUTS {
                builder.assert_zero(sel(S_ROOT + i) * en_in(i) * (out(t) - pv[PV_ROOT + t].clone()));
                builder.assert_zero(sel(S_TARGETS + i) * en_in(i) * (out(t) - pv[PV_KEY_IMAGES + L * i + t].clone()));
            }
            for j in 0..MAX_OUTPUTS {
                builder.assert_zero(
                    sel(S_TARGETS + MAX_INPUTS + j) * en_out(j) * (out(t) - pv[PV_OUTPUTS + 2 * L * j + t].clone()),
                );
            }
        }
        // a disabled slot moves no amount
        for l in 0..4 {
            for i in 0..MAX_INPUTS {
                builder.assert_zero(sel(S_AMT_IN + i) * (one.clone() - en_in(i)) * amount_limb(l));
            }
            for j in 0..MAX_OUTPUTS {
                builder.assert_zero(sel(S_TARGETS + MAX_INPUTS + j) * (one.clone() - en_out(j)) * amount_limb(l));
            }
        }

        // balance: inputs - outputs - fee = 0, limb by limb, one carry a row (carry = 6 bits - 32)
        let carry = |next: bool| -> AB::Expr {
            let mut c = AB::Expr::ZERO;
            for t in 0..CARRY_BITS {
                c += if next { col_next(C_CARRY + t) } else { col(C_CARRY + t) } * F::from_u32(1 << t);
            }
            c - AB::Expr::from(F::from_u32(32))
        };
        let base = F::from_u32(1 << 16);
        let d = |j: usize| -> AB::Expr { col(C_ACC + j) - pv[PV_FEE + j].clone() };
        builder.when(sel(S_BAL0)).assert_eq(d(0), carry(false) * base);
        builder.when(sel(S_BAL2)).assert_zero(d(3) + carry(false));

        // a node takes the row above as its left (bit 0) or right (bit 1) child (N_NODE is zero on the last row)
        for i in 0..L {
            let (a, b) = (in_a(next, i), in_b(next, i));
            builder.assert_zero(sel(N_NODE) * (a.clone() - out(i) + col_next(C_BIT) * (b - a)));
        }

        let mut t = builder.when_transition();
        let keep = AB::Expr::ONE - sel(N_APK);
        for i in 0..L {
            t.assert_zero(keep.clone() * (col_next(C_K + i) - col(C_K + i)));
            t.assert_zero(keep.clone() * (col_next(C_G + i) - col(C_G + i)));
            t.assert_eq(col_next(C_SAVED + i), col(C_SAVED + i) + sel(S_SAVE) * (out(i) - col(C_SAVED + i)));
            t.assert_zero(sel(N_OWNER) * (in_a(next, i) - out(i)));
            t.assert_zero(sel(N_LEAF) * (in_a(next, i) - col(C_SAVED + i)));
            t.assert_zero(sel(N_LEAF) * (in_b(next, i) - out(i)));
        }
        t.assert_eq(col_next(C_IDX_LO), keep.clone() * col(C_IDX_LO) + sel(N_POW_LO) * col_next(C_BIT));
        t.assert_eq(col_next(C_IDX_HI), keep * col(C_IDX_HI) + sel(N_POW_HI) * col_next(C_BIT));
        for j in 0..4 {
            t.assert_eq(col_next(C_ACC + j), col(C_ACC + j) + sel(S_SIGN) * amount_limb(j));
        }
        t.assert_zero(sel(S_BAL0) * (d(1) + carry(false) - carry(true) * base));
        t.assert_zero(sel(S_BAL1) * (d(2) + carry(false) - carry(true) * base));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_blake2s_with_salt_and_personalization() {
        use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
        let (a, b): (Digest, Digest) = (core::array::from_fn(|i| i as u32 * 77), core::array::from_fn(|i| i as u32 * 999));
        let c = [7u32, 8, 9];
        let salt: Vec<u8> = [TAG_NODE, c[0]].iter().flat_map(|w| w.to_le_bytes()).collect();
        let pers: Vec<u8> = [c[1], c[2]].iter().flat_map(|w| w.to_le_bytes()).collect();
        // unkeyed BLAKE2s-256 with this salt and personalization (the crate's Mac would prepend a key block)
        let mut core = blake2::Blake2sVarCore::new_with_params(&salt, &pers, 0, 32);
        let mut buf = Buffer::<blake2::Blake2sVarCore>::default();
        let msg: Vec<u8> = block(&a, &b).iter().flat_map(|w| w.to_le_bytes()).collect();
        buf.digest_blocks(&msg, |blocks| core.update_blocks(blocks));
        let mut out = Default::default();
        core.finalize_variable_core(&mut buf, &mut out);
        let want = out[..32].to_vec();
        let got: Vec<u8> = hash(TAG_NODE, &a, &b, c).iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(got, want);
    }

    /// Prove `t`'s trace against the statement `pv`, then verify.
    fn proves(t: &Transfer, pv: &[F]) -> bool {
        use crate::prover::{config_full, Tuning};
        use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
        let air = Blake2sTransferAir::new();
        let tu = Tuning::default();
        let (pre, vk) = setup_preprocessed(&config_full(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let c = config_full(&tu, None);
        let Ok(proof) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_with_preprocessed(&c, &air, t.trace(air.rows()), pv, Some(&pre))
        })) else {
            return false;
        };
        let Ok(proof) = proof else { return false };
        verify_with_preprocessed(&c, &air, &proof, pv, Some(&vk)).is_ok()
    }

    #[test]
    fn a_transfer_satisfies_the_constraints() {
        let t = sample(2, 3, 3);
        let air = Blake2sTransferAir::new();
        p3_air::check_constraints(&air, &t.trace(air.rows()), &t.public_values());
    }

    #[test]
    fn a_transfer_proves() {
        let t = sample(2, 3, 3);
        assert!(proves(&t, &t.public_values()));
    }

    #[test]
    fn a_transfer_proves_with_no_poseidon() {
        use crate::blake2s_config::config;
        use crate::prover::Tuning;
        use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
        let t = sample(2, 3, 3);
        let pv = t.public_values();
        let air = Blake2sTransferAir::new();
        let tu = Tuning::default();
        let (pre, vk) = setup_preprocessed(&config(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let c = config(&tu, None);
        let proof = prove_with_preprocessed(&c, &air, t.trace(air.rows()), &pv, Some(&pre)).unwrap();
        assert!(verify_with_preprocessed(&c, &air, &proof, &pv, Some(&vk)).is_ok());
        let mut bad = pv.clone();
        bad[PV_ROOT] += F::ONE;
        assert!(verify_with_preprocessed(&c, &air, &proof, &bad, Some(&vk)).is_err());
    }

    #[test]
    fn a_wrong_root_is_refused() {
        let mut t = sample(1, 2, 3);
        let mut pv = t.public_values();
        pv[PV_ROOT] += F::ONE;
        assert!(!proves(&t, &pv));
        t.root[0] ^= 1;
    }

    #[test]
    fn an_unbalanced_transfer_is_refused() {
        let mut t = sample(1, 2, 3);
        t.outputs[0].amount += 1;
        assert!(!proves(&t, &t.public_values()));
    }

    #[test]
    fn a_wrong_key_image_is_refused() {
        let t = sample(1, 2, 3);
        let mut pv = t.public_values();
        pv[PV_KEY_IMAGES + 3] += F::ONE;
        assert!(!proves(&t, &pv));
    }
}
