//! The BLAKE2s transfer relation on a narrow table: half a BLAKE2s round a row (pq_blake2s_air::rows), so a hash
//! takes 22 rows, and the relation's columns ride along. Same statement and relation as `blake2s`, except the key image,
//! which is H(KEY_IMAGE; kgi, leaf) as in tevador's sketch: it does not depend on the leaf's place in the tree.
//!
//! A relation's checks on a hash sit on its last row, which holds its input (message and salt words, the same on
//! every row of the hash) and its digest. The last row of one hash is next to the first row of the next, so the
//! links between hashes (Merkle path, saved values, running sums) are ordinary next-row constraints. On the other
//! rows the relation's selectors are zero, and the same constraints keep its columns unchanged.

use core::borrow::{Borrow, BorrowMut};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use pq_blake2s_air::rows::{
    digest_limb, eval_row, fill_hash, fill_padding, next_row_columns, selectors_vec, RowCols, RowSelectors, NUM_ROW_COLS, NUM_SELECTORS, ROWS_PER_HASH,
    SEL_LAST, SEL_SAME,
};

use crate::blake2s::{
    amount_commitment, amount_words, apk, block, hash, leaf, limbs, owner_commitment, Digest, Transfer, DEPTH, MAX_INPUTS, MAX_OUTPUTS,
    NUM_PUBLIC, TAG_AMOUNT, TAG_APK, TAG_KEY_IMAGE, TAG_LEAF, TAG_NODE, TAG_OWNER,
};
use crate::F;

const L: usize = 16;
const NR: usize = NUM_ROW_COLS;
const HASHES_PER_INPUT: usize = 5 + DEPTH;
const USED_HASHES: usize = HASHES_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS + 3;

const B_APK: usize = 0;
const B_OWNER: usize = 1;
const B_AMOUNT: usize = 2;
const B_LEAF: usize = 3;
const B_NODE: usize = 4;
const B_KEY_IMAGE: usize = 4 + DEPTH;

// main columns after the hash's
const C_K: usize = NR;
const C_G: usize = C_K + L;
const C_BIT: usize = C_G + L;
const C_SAVED: usize = C_BIT + 1;
const C_ACC: usize = C_SAVED + L;
const C_CARRY: usize = C_ACC + 4;
const CARRY_BITS: usize = 6;
pub const WIDTH: usize = C_CARRY + CARRY_BITS;

// preprocessed: the hash's row selectors, then the relation's (non-zero on a hash's last row only)
const R0: usize = NUM_SELECTORS;
const S_APK: usize = R0;
const S_OWNER: usize = R0 + 1;
const S_AMOUNT: usize = R0 + 2;
const S_LEAF: usize = R0 + 3;
const S_NODE: usize = R0 + 4;
const S_KEY_IMAGE: usize = R0 + 5;
const S_SAVE: usize = R0 + 6;
const S_SIGN: usize = R0 + 7;
const S_TAG: usize = R0 + 8;
const N_APK: usize = R0 + 9;
const N_OWNER: usize = R0 + 10;
const N_LEAF: usize = R0 + 11;
const N_NODE: usize = R0 + 12;
const S_BAL0: usize = R0 + 13;
const S_BAL1: usize = R0 + 14;
const S_BAL2: usize = R0 + 15;
const S_TARGETS: usize = R0 + 16;
const S_ROOT: usize = S_TARGETS + MAX_INPUTS + MAX_OUTPUTS;
const S_AMT_IN: usize = S_ROOT + MAX_INPUTS;
const PRE_WIDTH: usize = S_AMT_IN + MAX_INPUTS;

const PV_ROOT: usize = 0;
const PV_FEE: usize = L;
const PV_NOTES: usize = PV_FEE + 4;
const PV_KEY_IMAGES: usize = PV_NOTES + L;
const PV_OUTPUTS: usize = PV_KEY_IMAGES + L * MAX_INPUTS;
const PV_EN_IN: usize = PV_OUTPUTS + 2 * L * MAX_OUTPUTS;
const PV_EN_OUT: usize = PV_EN_IN + MAX_INPUTS;

/// The key image of the output with this leaf, for generate-image key g.
pub fn key_image(g: &Digest, leaf: &Digest) -> Digest {
    hash(TAG_KEY_IMAGE, g, leaf, [0; 3])
}

fn leaf_of(t: &Transfer, i: usize) -> Digest {
    let inp = &t.inputs[i];
    leaf(&owner_commitment(&apk(&inp.spend_key, &inp.image_key), &inp.rho), &amount_commitment(inp.amount, &inp.randomness))
}

pub fn public_values(t: &Transfer) -> Vec<F> {
    let mut pv = t.public_values();
    for i in 0..t.inputs.len() {
        let ki = key_image(&t.inputs[i].image_key, &leaf_of(t, i));
        pv[PV_KEY_IMAGES + L * i..PV_KEY_IMAGES + L * (i + 1)].copy_from_slice(&limbs(&ki));
    }
    pv
}

pub fn trace(this: &Transfer, rows: usize) -> RowMajorMatrix<F> {
    assert!(rows >= USED_HASHES * ROWS_PER_HASH && rows.is_power_of_two());
    let t = this.padded();
    let z = [0u32; 8];
    let mut hashes: Vec<(u32, Digest, Digest, [u32; 3])> = Vec::new();
    let mut owners = Vec::new();
    let mut leaves = Vec::new();
    for i in &t.inputs {
        let (k, g) = (i.spend_key, i.image_key);
        let a = apk(&k, &g);
        let owner = owner_commitment(&a, &i.rho);
        let amount_c = amount_commitment(i.amount, &i.randomness);
        let lf = leaf(&owner, &amount_c);
        hashes.push((TAG_APK, k, g, [0; 3]));
        hashes.push((TAG_OWNER, a, i.rho, [0; 3]));
        hashes.push((TAG_AMOUNT, i.randomness, z, amount_words(i.amount)));
        hashes.push((TAG_LEAF, owner, amount_c, [0; 3]));
        let mut cur = lf;
        for level in 0..DEPTH {
            let sib = i.path[level];
            let (l, r) = if (i.leaf_index >> level) & 1 == 0 { (cur, sib) } else { (sib, cur) };
            hashes.push((TAG_NODE, l, r, [0; 3]));
            cur = hash(TAG_NODE, &l, &r, [0; 3]);
        }
        hashes.push((TAG_KEY_IMAGE, g, lf, [0; 3]));
        owners.push(owner);
        leaves.push(lf);
    }
    for o in &t.outputs {
        hashes.push((TAG_AMOUNT, o.randomness, z, amount_words(o.amount)));
    }
    let bal = HASHES_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS;
    while hashes.len() < bal + 3 {
        hashes.push((0, z, z, [0; 3]));
    }

    let mut values = F::zero_vec(rows * WIDTH);
    let (mut k, mut g, mut saved) = (z, z, z);
    let mut acc = [0i64; 4];
    let mut carries = [0i64; 3];
    let mut bit = 0u32;
    let mut chunks: Vec<&mut [F]> = values.chunks_mut(WIDTH).collect();
    let n_hash_rows = hashes.len() * ROWS_PER_HASH;
    for (h, &(tag, a, b, c)) in hashes.iter().enumerate() {
        let in_block = h < HASHES_PER_INPUT * MAX_INPUTS;
        let (input, at) = (h / HASHES_PER_INPUT, h % HASHES_PER_INPUT);
        if in_block && at == B_APK {
            k = t.inputs[input].spend_key;
            g = t.inputs[input].image_key;
        }
        if in_block && (B_NODE..B_NODE + DEPTH).contains(&at) {
            bit = (t.inputs[input].leaf_index >> (at - B_NODE)) & 1;
        }
        if h == bal {
            let mut carry = 0i64;
            for j in 0..3 {
                let d = acc[j] - ((this.fee >> (16 * j)) & 0xffff) as i64 + carry;
                carry = d.div_euclid(1 << 16);
                carries[j] = carry;
            }
        }
        let carry_bits = if h >= bal && h < bal + 3 { (carries[h - bal] + 32).clamp(0, 63) as u64 } else { 0 };
        let rows_h = &mut chunks[h * ROWS_PER_HASH..(h + 1) * ROWS_PER_HASH];
        {
            let mut cols: Vec<&mut RowCols<F>> = rows_h.iter_mut().map(|r| (&mut r[..NR]).borrow_mut()).collect();
            fill_hash(&mut cols, &block(&a, &b), [tag, c[0], c[1], c[2]]);
        }
        for v in rows_h.iter_mut() {
            v[C_K..C_K + L].copy_from_slice(&limbs(&k));
            v[C_G..C_G + L].copy_from_slice(&limbs(&g));
            v[C_SAVED..C_SAVED + L].copy_from_slice(&limbs(&saved));
            v[C_BIT] = F::from_u32(bit);
            for j in 0..4 {
                v[C_ACC + j] = F::from_i64(acc[j]);
            }
            for b in 0..CARRY_BITS {
                v[C_CARRY + b] = F::from_u64((carry_bits >> b) & 1);
            }
        }
        let amount = if in_block && at == B_AMOUNT {
            Some((t.inputs[input].amount, 1))
        } else if !in_block && h < bal {
            Some((t.outputs[h - HASHES_PER_INPUT * MAX_INPUTS].amount, -1))
        } else {
            None
        };
        if let Some((am, sign)) = amount {
            for (j, x) in acc.iter_mut().enumerate() {
                *x += sign * ((am >> (16 * j)) & 0xffff) as i64;
            }
        }
        if in_block && at == B_OWNER {
            saved = owners[input];
        }
        if in_block && at == B_LEAF {
            saved = leaves[input];
        }
    }
    for v in chunks[n_hash_rows..].iter_mut() {
        fill_padding((&mut v[..NR]).borrow_mut());
        v[C_K..C_K + L].copy_from_slice(&limbs(&k));
        v[C_G..C_G + L].copy_from_slice(&limbs(&g));
        v[C_SAVED..C_SAVED + L].copy_from_slice(&limbs(&saved));
        for j in 0..4 {
            v[C_ACC + j] = F::from_i64(acc[j]);
        }
    }
    RowMajorMatrix::new(values, WIDTH)
}

pub struct Blake2sRowsTransferAir {
    pub log_rows: usize,
}

impl Blake2sRowsTransferAir {
    pub fn new() -> Self {
        Self { log_rows: (USED_HASHES * ROWS_PER_HASH).next_power_of_two().trailing_zeros() as usize }
    }
    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }
}

impl Default for Blake2sRowsTransferAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for Blake2sRowsTransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let (rows, pw) = (self.rows(), PRE_WIDTH);
        let mut v = F::zero_vec(rows * pw);
        let n_hashes = USED_HASHES;
        for row in 0..rows {
            let r = if row < n_hashes * ROWS_PER_HASH { Some(row % ROWS_PER_HASH) } else { None };
            for (c, x) in selectors_vec(r).iter().enumerate() {
                v[row * pw + c] = F::from_u32(*x);
            }
        }
        // the relation's selectors of hash h, on its last row
        let fin = |h: usize| h * ROWS_PER_HASH + ROWS_PER_HASH - 1;
        let mut set = |h: usize, c: usize, x: F| v[fin(h) * pw + c] = x;
        for i in 0..MAX_INPUTS {
            let base = i * HASHES_PER_INPUT;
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
            set(base + B_LEAF, S_SAVE, F::ONE);
            set(base + B_LEAF, S_TAG, F::from_u32(TAG_LEAF));
            for level in 0..DEPTH {
                set(base + B_NODE + level, S_NODE, F::ONE);
                set(base + B_NODE + level, S_TAG, F::from_u32(TAG_NODE));
            }
            set(base + B_NODE + DEPTH - 1, S_ROOT + i, F::ONE);
            set(base + B_KEY_IMAGE, S_KEY_IMAGE, F::ONE);
            set(base + B_KEY_IMAGE, S_TAG, F::from_u32(TAG_KEY_IMAGE));
            set(base + B_KEY_IMAGE, S_TARGETS + i, F::ONE);
        }
        for j in 0..MAX_OUTPUTS {
            let h = HASHES_PER_INPUT * MAX_INPUTS + j;
            set(h, S_AMOUNT, F::ONE);
            set(h, S_SIGN, F::NEG_ONE);
            set(h, S_TAG, F::from_u32(TAG_AMOUNT));
            set(h, S_TARGETS + MAX_INPUTS + j, F::ONE);
        }
        let bal = HASHES_PER_INPUT * MAX_INPUTS + MAX_OUTPUTS;
        set(bal, S_BAL0, F::ONE);
        set(bal + 1, S_BAL1, F::ONE);
        set(bal + 2, S_BAL2, F::ONE);
        // what kind the next hash is, on this hash's last row
        for h in 0..n_hashes - 1 {
            for (n, c) in [(N_APK, S_APK), (N_OWNER, S_OWNER), (N_LEAF, S_LEAF), (N_NODE, S_NODE)] {
                v[fin(h) * pw + n] = v[fin(h + 1) * pw + c];
            }
        }
        Some(RowMajorMatrix::new(v, pw))
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        next_row_columns().into_iter().chain(NR..WIDTH).collect()
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Blake2sRowsTransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_row: Vec<AB::Var> = main.current_slice().to_vec();
        let next_row: Vec<AB::Var> = main.next_slice().to_vec();
        let pre = builder.preprocessed().clone();
        let s: Vec<AB::Var> = pre.current_slice().to_vec();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let local: &RowCols<AB::Var> = local_row[..NR].borrow();
        let next: &RowCols<AB::Var> = next_row[..NR].borrow();
        let sel = |c: usize| -> AB::Expr { s[c].into() };
        let fin = sel(SEL_LAST);

        // the hashes (nothing reads the next row on a hash's last row or a padding row)
        let hs: Vec<AB::Expr> = (0..NUM_SELECTORS).map(sel).collect();
        let rs = RowSelectors::from_slice(&hs);
        eval_row(builder, local, next, &rs);

        let col = |c: usize| -> AB::Expr { local_row[c].into() };
        let col_next = |c: usize| -> AB::Expr { next_row[c].into() };
        let in_a = |c: &RowCols<AB::Var>, i: usize| -> AB::Expr { c.m[i / 2][i % 2].into() };
        let in_b = |c: &RowCols<AB::Var>, i: usize| -> AB::Expr { c.m[8 + i / 2][i % 2].into() };
        let param = |k: usize, h: usize| -> AB::Expr { local.p[k][h].into() };
        let out = |i: usize| digest_limb::<AB>(local, i);

        // the tag on every last row, so the kinds of hash never collide; c is zero except for amounts (c0, c1)
        builder.when(fin.clone()).assert_eq(param(0, 0), sel(S_TAG));
        builder.when(fin.clone()).assert_zero(param(0, 1));
        for k in 1..4 {
            for h in 0..2 {
                for z in [S_APK, S_OWNER, S_LEAF, S_NODE, S_KEY_IMAGE] {
                    builder.when(sel(z)).assert_zero(param(k, h));
                }
            }
        }
        for h in 0..2 {
            builder.when(sel(S_AMOUNT)).assert_zero(param(3, h));
        }
        let amount_limb = |j: usize| param(1 + j / 2, j % 2);

        builder.assert_bool(col(C_BIT));
        for b in 0..CARRY_BITS {
            builder.assert_bool(col(C_CARRY + b));
        }
        for j in 0..4 {
            builder.when_first_row().assert_zero(col(C_ACC + j));
        }

        for i in 0..L {
            builder.when(sel(S_APK)).assert_eq(in_a(local, i), col(C_K + i));
            builder.when(sel(S_APK)).assert_eq(in_b(local, i), col(C_G + i));
            builder.when(sel(S_AMOUNT)).assert_zero(in_b(local, i));
            // key image = H(kgi, leaf), the leaf saved on its row
            builder.when(sel(S_KEY_IMAGE)).assert_eq(in_a(local, i), col(C_G + i));
            builder.when(sel(S_KEY_IMAGE)).assert_eq(in_b(local, i), col(C_SAVED + i));
        }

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

        for t in 0..L {
            for i in 0..MAX_INPUTS {
                builder.assert_zero(sel(S_ROOT + i) * en_in(i) * (out(t) - pv[PV_ROOT + t].clone()));
                builder.assert_zero(sel(S_TARGETS + i) * en_in(i) * (out(t) - pv[PV_KEY_IMAGES + L * i + t].clone()));
            }
            for j in 0..MAX_OUTPUTS {
                builder.assert_zero(sel(S_TARGETS + MAX_INPUTS + j) * en_out(j) * (out(t) - pv[PV_OUTPUTS + 2 * L * j + t].clone()));
            }
        }
        for l in 0..4 {
            for i in 0..MAX_INPUTS {
                builder.assert_zero(sel(S_AMT_IN + i) * (one.clone() - en_in(i)) * amount_limb(l));
            }
            for j in 0..MAX_OUTPUTS {
                builder.assert_zero(sel(S_TARGETS + MAX_INPUTS + j) * (one.clone() - en_out(j)) * amount_limb(l));
            }
        }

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

        // a node takes the hash before as its left (bit 0) or right (bit 1) child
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
        for j in 0..4 {
            t.assert_eq(col_next(C_ACC + j), col(C_ACC + j) + sel(S_SIGN) * amount_limb(j));
        }
        t.assert_zero(sel(S_BAL0) * (d(1) + carry(false) - carry(true) * base));
        t.assert_zero(sel(S_BAL1) * (d(2) + carry(false) - carry(true) * base));
        // within a hash, the carry stays (the balance reads it on the hash's first and last rows)
        for b in 0..CARRY_BITS {
            t.assert_zero(sel(SEL_SAME) * (col_next(C_CARRY + b) - col(C_CARRY + b)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2s::sample;

    #[test]
    fn a_transfer_satisfies_the_constraints() {
        let t = sample(2, 3, 3);
        let air = Blake2sRowsTransferAir::new();
        p3_air::check_constraints(&air, &trace(&t, air.rows()), &public_values(&t));
    }

    fn proves(t: &Transfer, pv: &[F]) -> bool {
        use crate::blake2s_config::config;
        use crate::prover::Tuning;
        use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
        let air = Blake2sRowsTransferAir::new();
        let tu = Tuning::default();
        let (pre, vk) = setup_preprocessed(&config(&tu, Some(0)), &air, air.log_rows).unwrap().unwrap();
        let c = config(&tu, None);
        let Ok(proof) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_with_preprocessed(&c, &air, trace(t, air.rows()), pv, Some(&pre))
        })) else {
            return false;
        };
        let Ok(proof) = proof else { return false };
        verify_with_preprocessed(&c, &air, &proof, pv, Some(&vk)).is_ok()
    }

    #[test]
    fn a_transfer_proves_with_no_poseidon() {
        let t = sample(2, 3, 3);
        assert!(proves(&t, &public_values(&t)));
    }

    #[test]
    fn a_wrong_root_is_refused() {
        let t = sample(1, 2, 3);
        let mut pv = public_values(&t);
        pv[PV_ROOT] += F::ONE;
        assert!(!proves(&t, &pv));
    }

    #[test]
    fn an_unbalanced_transfer_is_refused() {
        let mut t = sample(1, 2, 3);
        t.outputs[0].amount += 1;
        assert!(!proves(&t, &public_values(&t)));
    }

    #[test]
    fn a_wrong_key_image_is_refused() {
        let t = sample(1, 2, 3);
        let mut pv = public_values(&t);
        pv[PV_KEY_IMAGES + 3] += F::ONE;
        assert!(!proves(&t, &pv));
        // the key image does not depend on the leaf's place in the tree
        let mut moved = t.clone();
        moved.inputs[0].leaf_index ^= 2;
        assert_eq!(public_values(&moved)[PV_KEY_IMAGES..PV_KEY_IMAGES + L], public_values(&t)[PV_KEY_IMAGES..PV_KEY_IMAGES + L]);
    }
}
