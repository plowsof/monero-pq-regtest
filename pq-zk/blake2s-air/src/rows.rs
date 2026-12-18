//! BLAKE2s with one round a row, so a table stays narrow: a hash takes `ROWS_PER_HASH` rows, ten rounds and a final
//! row that makes the digest. Each row of a STARK's trace is opened at every query, so a narrow table makes a small
//! proof; the rows grow tenfold, which costs the proof only a few Merkle levels.
//!
//! What it hashes: BLAKE2s-256 of one 64-byte block `m`, unkeyed, with salt `(p0, p1)` and personalization
//! `(p2, p3)`: h = IV xor the parameter block, t = 64, f0 = last block. On every row of a hash the columns `m` (the
//! message as 16-bit limbs) and `p` (the four salt and personalization words as 16-bit limbs) hold the same values,
//! so a relation can read a hash's input and its digest on its final row.
//!
//! The caller lays out rows and gives each row its selectors (preprocessed columns): `first` on a hash's first row,
//! `chain` on the rows whose next row belongs to the same hash, `round[r]` on round r's row, `fin` on the final row.
//! A row with none of `chain` and `fin` and with `first` and `round[0]` is a padding row: a lone first round.

use alloc::vec::Vec;
use core::array;
use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use itertools::izip;
use p3_air::utils::{pack_bits_le, u32_to_bits_le, xor_32_shift};
use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField64};

use crate::air::Blake2sAir;
use crate::constants::{iv, schedule, ROUNDS, SIGMA, U32_LIMBS};
use crate::{Blake2sState, FullRound};

pub const ROWS_PER_HASH: usize = ROUNDS + 1;
/// BLAKE2s parameter word 0: 32-byte digest, no key, fanout 1, depth 1.
pub const PARAM0: u32 = 0x0101_0020;
/// t0 = 64 bytes, t1 = 0, f0 = last block, f1 = 0.
pub const TF: [u32; 4] = [64, 0, u32::MAX, 0];

const ROUND_COLS: usize = size_of::<FullRound<u8>>();

/// The final row's use of the round columns.
#[repr(C)]
pub struct FinalCols<T> {
    /// h[4..8] = IV[4..8] xor p, as bits
    pub h_hi: [[T; 32]; 4],
    /// v[8..12] as bits
    pub v2: [[T; 32]; 4],
    /// v[0..4] xor v[8..12]
    pub lo: [[T; 32]; 4],
    /// v[4..8] xor v[12..16]
    pub hi: [[T; 32]; 4],
    /// digest words 4..8 = h[4..8] xor hi
    pub out_hi: [[T; 32]; 4],
    pub unused: [T; ROUND_COLS - 5 * 128],
}

#[repr(C)]
pub struct RoundCols<T> {
    pub state_in: Blake2sState<T>,
    round: [T; ROUND_COLS],
    pub m: [[T; U32_LIMBS]; 16],
    pub m_sched: [[T; U32_LIMBS]; 16],
    pub p: [[T; U32_LIMBS]; 4],
    /// on round r < 8, the bits of message words 2r and 2r + 1: range checks of the message limbs
    pub m_bits: [[T; 32]; 2],
}

pub const NUM_ROUND_COLS: usize = size_of::<RoundCols<u8>>();

fn cast<A, B>(a: &A) -> &B {
    debug_assert_eq!(size_of::<A>(), size_of::<B>());
    unsafe { &*(a as *const A as *const B) }
}
fn cast_mut<A, B>(a: &mut A) -> &mut B {
    debug_assert_eq!(size_of::<A>(), size_of::<B>());
    unsafe { &mut *(a as *mut A as *mut B) }
}

impl<T> RoundCols<T> {
    pub fn full_round(&self) -> &FullRound<T> {
        cast(&self.round)
    }
    pub fn full_round_mut(&mut self) -> &mut FullRound<T> {
        cast_mut(&mut self.round)
    }
    pub fn fin(&self) -> &FinalCols<T> {
        cast(&self.round)
    }
    pub fn fin_mut(&mut self) -> &mut FinalCols<T> {
        cast_mut(&mut self.round)
    }
}

impl<T> Borrow<RoundCols<T>> for [T] {
    fn borrow(&self) -> &RoundCols<T> {
        debug_assert_eq!(self.len(), NUM_ROUND_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<RoundCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<RoundCols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut RoundCols<T> {
        debug_assert_eq!(self.len(), NUM_ROUND_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<RoundCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

/// A row's selectors, as expressions of the caller's preprocessed columns.
pub struct RowSelectors<E> {
    pub first: E,
    pub chain: E,
    pub fin: E,
    pub round: [E; ROUNDS],
}

/// The chaining value for salt and personalization words p.
pub fn chaining_value(p: [u32; 4]) -> [u32; 8] {
    let mut h: [u32; 8] = array::from_fn(iv);
    h[0] ^= PARAM0;
    for k in 0..4 {
        h[4 + k] ^= p[k];
    }
    h
}

fn pack_xor_const<AB: AirBuilder>(bits: &[AB::Var], c: u32) -> AB::Expr {
    bits.iter().enumerate().rev().fold(AB::Expr::ZERO, |acc, (j, &b)| {
        let v: AB::Expr = if (c >> j) & 1 == 1 { AB::Expr::ONE - b.into() } else { b.into() };
        acc.double() + v
    })
}

/// Limb i (of 16) of the digest, on a final row: a linear expression.
pub fn digest_limb<AB: AirBuilder>(local: &RoundCols<AB::Var>, i: usize) -> AB::Expr {
    let (w, h) = (i / 2, i % 2);
    let f = local.fin();
    if w < 4 {
        // h[w] is a constant: the digest is lo xor that constant
        let c = chaining_value([0; 4])[w];
        pack_xor_const::<AB>(&f.lo[w][16 * h..16 * h + 16], c >> (16 * h))
    } else {
        pack_bits_le(f.out_hi[w - 4][16 * h..16 * h + 16].iter().copied())
    }
}

/// The constraints of one row; `next` is the following row (its constraints are gated by `chain`).
pub fn eval_row<AB: AirBuilder>(
    builder: &mut AB,
    local: &RoundCols<AB::Var>,
    next: &RoundCols<AB::Var>,
    s: &RowSelectors<AB::Expr>,
) {
    let not_fin = AB::Expr::ONE - s.fin.clone();
    // the message in the order this row's round uses it
    for j in 0..16 {
        for l in 0..U32_LIMBS {
            let mut want = AB::Expr::ZERO;
            for r in 0..ROUNDS {
                want += s.round[r].clone() * local.m[SIGMA[r][j]][l].into();
            }
            builder.assert_eq(local.m_sched[j][l], want);
        }
    }
    // the message limbs are 16-bit: round r < 8 holds the bits of words 2r and 2r + 1
    for k in 0..2 {
        builder.assert_bools(local.m_bits[k]);
        for r in 0..8 {
            for l in 0..U32_LIMBS {
                let packed = pack_bits_le(local.m_bits[k][16 * l..16 * l + 16].iter().copied());
                builder.when(s.round[r].clone()).assert_eq(packed, local.m[2 * r + k][l]);
            }
        }
    }
    // the round, except on a final row
    {
        let m_vec: [[AB::Expr; 2]; 16] = local.m_sched.map(|w| w.map(Into::into));
        let mut b = builder.when(not_fin.clone());
        Blake2sAir {}.verify_round_pub(&mut b, &local.state_in, local.full_round(), &m_vec);
        for bits in local.state_in.row1.iter().chain(local.state_in.row3.iter()) {
            b.assert_bools(*bits);
        }
    }
    // the first row starts from h and IV
    {
        let h = chaining_value([0; 4]);
        let mut b = builder.when(s.first.clone());
        for w in 0..4 {
            b.assert_eq(local.state_in.row0[w][0], AB::Expr::from_u32(h[w] & 0xffff));
            b.assert_eq(local.state_in.row0[w][1], AB::Expr::from_u32(h[w] >> 16));
            b.assert_eq(local.state_in.row2[w][0], AB::Expr::from_u32(iv(w) & 0xffff));
            b.assert_eq(local.state_in.row2[w][1], AB::Expr::from_u32(iv(w) >> 16));
            // row1 = h[4..8] = IV[4..8] xor p
            for l in 0..U32_LIMBS {
                let bits = &local.state_in.row1[w][16 * l..16 * l + 16];
                b.assert_eq(pack_xor_const::<AB>(bits, iv(4 + w) >> (16 * l)), local.p[w][l]);
            }
            // row3 = IV[4..8] xor (t, f)
            let c = iv(4 + w) ^ TF[w];
            for (j, &bit) in local.state_in.row3[w].iter().enumerate() {
                b.assert_eq(bit, AB::Expr::from_bool((c >> j) & 1 == 1));
            }
        }
    }
    // within a hash: the next round starts where this one ended, on the same message and parameters
    {
        let mut b = builder.when(s.chain.clone());
        let out = &local.full_round().state_output;
        for w in 0..4 {
            for l in 0..U32_LIMBS {
                b.assert_eq(next.state_in.row0[w][l], out.row0[w][l]);
                b.assert_eq(next.state_in.row2[w][l], out.row2[w][l]);
            }
            for j in 0..32 {
                b.assert_eq(next.state_in.row1[w][j], out.row1[w][j]);
                b.assert_eq(next.state_in.row3[w][j], out.row3[w][j]);
            }
        }
        for (x, y) in local.m.iter().flatten().zip(next.m.iter().flatten()) {
            b.assert_eq(*y, *x);
        }
        for (x, y) in local.p.iter().flatten().zip(next.p.iter().flatten()) {
            b.assert_eq(*y, *x);
        }
    }
    // the final row: digest = h xor v[0..8] xor v[8..16]
    {
        let f = local.fin();
        let v = &local.state_in;
        let mut b = builder.when(s.fin.clone());
        for w in 0..4 {
            b.assert_bools(f.h_hi[w]);
            b.assert_bools(f.out_hi[w]);
            for l in 0..U32_LIMBS {
                let bits = &f.h_hi[w][16 * l..16 * l + 16];
                b.assert_eq(pack_xor_const::<AB>(bits, iv(4 + w) >> (16 * l)), local.p[w][l]);
                let v2 = pack_bits_le(f.v2[w][16 * l..16 * l + 16].iter().copied());
                b.assert_eq(v2, v.row2[w][l]);
            }
        }
        // lo = v[0..4] xor v[8..12]: v0 = lo xor v2 (this also checks lo and v2 are bits)
        for (lo_bits, v0, v2) in izip!(f.lo.iter(), v.row0.iter(), f.v2.iter()) {
            xor_32_shift(&mut b, v0, lo_bits, v2, 0);
        }
        for w in 0..4 {
            for j in 0..32 {
                let hi = v.row1[w][j].into().xor(&v.row3[w][j].into());
                b.assert_eq(f.hi[w][j], hi);
                let out = f.h_hi[w][j].into().xor(&f.hi[w][j].into());
                b.assert_eq(f.out_hi[w][j], out);
            }
        }
    }
}

fn save<F: PrimeField64>(s: &mut Blake2sState<F>, v: &[[u32; 4]; 4]) {
    s.row0 = array::from_fn(|i| [F::from_u16(v[0][i] as u16), F::from_u16((v[0][i] >> 16) as u16)]);
    s.row1 = array::from_fn(|i| u32_to_bits_le(v[1][i]));
    s.row2 = array::from_fn(|i| [F::from_u16(v[2][i] as u16), F::from_u16((v[2][i] >> 16) as u16)]);
    s.row3 = array::from_fn(|i| u32_to_bits_le(v[3][i]));
}

fn limbs<F: PrimeField64>(x: u32) -> [F; 2] {
    [F::from_u16(x as u16), F::from_u16((x >> 16) as u16)]
}

/// Fill the `ROWS_PER_HASH` rows of one hash of message m with salt and personalization p. Returns the digest.
pub fn fill_hash<F: PrimeField64>(rows: &mut [&mut RoundCols<F>], m: &[u32; 16], p: [u32; 4]) -> [u32; 8] {
    assert_eq!(rows.len(), ROWS_PER_HASH);
    let h = chaining_value(p);
    let mut state = [[h[0], h[1], h[2], h[3]], [h[4], h[5], h[6], h[7]], [iv(0), iv(1), iv(2), iv(3)], array::from_fn(|i| iv(4 + i) ^ TF[i])];
    for (r, row) in rows.iter_mut().enumerate() {
        row.m = array::from_fn(|i| limbs(m[i]));
        row.p = array::from_fn(|i| limbs(p[i]));
        save(&mut row.state_in, &state);
        if r < ROUNDS {
            let ms = schedule(m, r);
            row.m_sched = array::from_fn(|i| limbs(ms[i]));
            if r < 8 {
                row.m_bits = array::from_fn(|k| u32_to_bits_le(m[2 * r + k]));
            }
            crate::generation::generate_round_pub(row.full_round_mut(), &mut state, &ms);
        }
    }
    let fin = rows[ROUNDS].fin_mut();
    let lo: [u32; 4] = array::from_fn(|i| state[0][i] ^ state[2][i]);
    let hi: [u32; 4] = array::from_fn(|i| state[1][i] ^ state[3][i]);
    fin.h_hi = array::from_fn(|i| u32_to_bits_le(h[4 + i]));
    fin.v2 = array::from_fn(|i| u32_to_bits_le(state[2][i]));
    fin.lo = array::from_fn(|i| u32_to_bits_le(lo[i]));
    fin.hi = array::from_fn(|i| u32_to_bits_le(hi[i]));
    fin.out_hi = array::from_fn(|i| u32_to_bits_le(h[4 + i] ^ hi[i]));
    array::from_fn(|i| if i < 4 { h[i] ^ lo[i] } else { h[i] ^ hi[i - 4] })
}

/// A padding row: the first round of hashing zeros, on its own.
pub fn fill_padding<F: PrimeField64>(row: &mut RoundCols<F>) {
    let h = chaining_value([0; 4]);
    let mut state = [[h[0], h[1], h[2], h[3]], [h[4], h[5], h[6], h[7]], [iv(0), iv(1), iv(2), iv(3)], array::from_fn(|i| iv(4 + i) ^ TF[i])];
    let m = [0u32; 16];
    row.m = array::from_fn(|i| limbs(m[i]));
    row.p = array::from_fn(|_| limbs(0));
    save(&mut row.state_in, &state);
    row.m_sched = array::from_fn(|_| limbs(0));
    crate::generation::generate_round_pub(row.full_round_mut(), &mut state, &m);
}

/// The selectors of row `r` of a hash (`r` < `ROWS_PER_HASH`), or of a padding row (`None`), as 0/1 values.
pub fn selectors(r: Option<usize>) -> RowSelectors<u32> {
    let mut round = [0; ROUNDS];
    match r {
        None => {
            round[0] = 1;
            RowSelectors { first: 1, chain: 0, fin: 0, round }
        }
        Some(r) => {
            if r < ROUNDS {
                round[r] = 1;
            }
            RowSelectors { first: (r == 0) as u32, chain: (r < ROUNDS) as u32, fin: (r == ROUNDS) as u32, round }
        }
    }
}

pub fn selectors_vec(r: Option<usize>) -> Vec<u32> {
    let s = selectors(r);
    let mut v = alloc::vec![s.first, s.chain, s.fin];
    v.extend_from_slice(&s.round);
    v
}

pub const NUM_SELECTORS: usize = 3 + ROUNDS;

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::borrow::{Borrow, BorrowMut};

    use p3_air::{Air, BaseAir, WindowAccess};
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_matrix::Matrix;

    use super::*;

    type F = KoalaBear;

    /// A table of hashes then padding rows; its selectors are the first columns.
    struct Rows {
        n: usize,
    }
    const W: usize = NUM_SELECTORS + NUM_ROUND_COLS;

    impl BaseAir<F> for Rows {
        fn width(&self) -> usize {
            W
        }
        fn max_constraint_degree(&self) -> Option<usize> {
            Some(4)
        }
    }
    impl<AB: AirBuilder<F = F>> Air<AB> for Rows {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let l: Vec<AB::Var> = main.current_slice().to_vec();
            let n: Vec<AB::Var> = main.next_slice().to_vec();
            let e = |i: usize| -> AB::Expr { l[i].into() };
            let s = RowSelectors { first: e(0), chain: e(1), fin: e(2), round: core::array::from_fn(|r| e(3 + r)) };
            let local: &RoundCols<AB::Var> = l[NUM_SELECTORS..].borrow();
            let next: &RoundCols<AB::Var> = n[NUM_SELECTORS..].borrow();
            let mut t = builder.when_transition();
            eval_row(&mut t, local, next, &s);
            let _ = self.n;
        }
    }

    fn table(msgs: &[([u32; 16], [u32; 4])], rows: usize) -> (RowMajorMatrix<F>, Vec<[u32; 8]>) {
        let mut v = F::zero_vec(rows * W);
        let mut digests = Vec::new();
        let mut chunks: Vec<&mut [F]> = v.chunks_mut(W).collect();
        let mut at = 0;
        for (m, p) in msgs {
            for r in 0..ROWS_PER_HASH {
                for (k, x) in selectors_vec(Some(r)).iter().enumerate() {
                    chunks[at + r][k] = F::from_u32(*x);
                }
            }
            let mut cols: Vec<&mut RoundCols<F>> =
                chunks[at..at + ROWS_PER_HASH].iter_mut().map(|c| (&mut c[NUM_SELECTORS..]).borrow_mut()).collect();
            digests.push(fill_hash(&mut cols, m, *p));
            at += ROWS_PER_HASH;
        }
        for c in chunks[at..].iter_mut() {
            for (k, x) in selectors_vec(None).iter().enumerate() {
                c[k] = F::from_u32(*x);
            }
            fill_padding((&mut c[NUM_SELECTORS..]).borrow_mut());
        }
        (RowMajorMatrix::new(v, W), digests)
    }

    #[test]
    fn rows_match_blake2s_with_salt_and_personalization() {
        let m: [u32; 16] = core::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
        let p = [5u32, 7, 8, 9];
        let (trace, digests) = table(&[(m, p), (m, [1, 2, 3, 4])], 32);
        p3_air::check_constraints(&Rows { n: 2 }, &trace, &[]);
        let msg: Vec<u8> = m.iter().flat_map(|w| w.to_le_bytes()).collect();
        let salt: Vec<u8> = p[..2].iter().flat_map(|w| w.to_le_bytes()).collect();
        let pers: Vec<u8> = p[2..].iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut h = blake2::Blake2sVarCore::new_with_params(&salt, &pers, 0, 32);
        let want = {
            use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
            let mut buf = Buffer::<blake2::Blake2sVarCore>::default();
            buf.digest_blocks(&msg, |b| h.update_blocks(b));
            let mut out = Default::default();
            h.finalize_variable_core(&mut buf, &mut out);
            out[..32].to_vec()
        };
        let got: Vec<u8> = digests[0].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(got, want);
        // the final row's digest limbs are the digest
        let row = trace.row_slice(ROWS_PER_HASH - 1).unwrap();
        let cols: &RoundCols<F> = row[NUM_SELECTORS..].borrow();
        for i in 0..16 {
            let w = digests[0][i / 2] >> (16 * (i % 2)) & 0xffff;
            let f = cols.fin();
            let bits: &[F] = if i < 8 { &f.lo[i / 2][16 * (i % 2)..16 * (i % 2) + 16] } else { &f.out_hi[i / 2 - 4][16 * (i % 2)..16 * (i % 2) + 16] };
            let x = bits.iter().enumerate().fold(0u32, |a, (j, b)| a | ((*b == F::ONE) as u32) << j);
            let c = if i < 8 { chaining_value([0; 4])[i / 2] >> (16 * (i % 2)) & 0xffff } else { 0 };
            assert_eq!(x ^ c, w, "limb {i}");
        }
    }

    #[test]
    #[should_panic]
    fn a_message_limb_out_of_range_is_refused() {
        // limb 0 of word 3 raised by 2^16, limb 1 lowered by 1: the same 32-bit word, not 16-bit limbs
        let (mut trace, _) = table(&[([3; 16], [0; 4])], 16);
        let m_at = NUM_SELECTORS + 272 + ROUND_COLS + 3 * 2;
        for row in 0..ROWS_PER_HASH {
            trace.values[row * W + m_at] += F::from_u32(1 << 16);
            trace.values[row * W + m_at + 1] -= F::ONE;
        }
        p3_air::check_constraints(&Rows { n: 1 }, &trace, &[]);
    }

    #[test]
    #[should_panic]
    fn a_wrong_round_is_refused() {
        let (mut trace, _) = table(&[([3; 16], [0; 4])], 16);
        // flip one bit of round 4's state
        let at = 4 * W + NUM_SELECTORS + 300;
        trace.values[at] = F::ONE - trace.values[at];
        p3_air::check_constraints(&Rows { n: 1 }, &trace, &[]);
    }
}
