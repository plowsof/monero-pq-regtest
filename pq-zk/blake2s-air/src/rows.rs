//! BLAKE2s with half a round a row, so a table stays narrow. Each row of a STARK's trace is opened at every query,
//! so the proof grows with the width; more rows cost it only a few Merkle levels.
//!
//! A hash takes `ROWS_PER_HASH` rows: 20 steps (each round's column step, then its diagonal step), then two final
//! rows that make the digest. A step's row holds the state before the step and the state halfway through its four G
//! functions; the step's output is the next row's state.
//!
//! What it hashes: BLAKE2s-256 of one 64-byte block `m`, unkeyed, with salt `(p0, p1)` and personalization
//! `(p2, p3)`: h = IV xor the parameter block, t = 64, f0 = last block. On every row of a hash the columns `m` (the
//! message as 16-bit limbs) and `p` (the four salt and personalization words as 16-bit limbs) hold the same values,
//! so a relation reads a hash's input and its digest (`digest_limb`) on its last row.
//!
//! The caller lays out the rows and gives each its selectors (preprocessed columns, `selectors_vec`). A padding row
//! is a lone first row: only the starting state is checked.

use alloc::vec::Vec;
use core::array;
use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::utils::{pack_bits_le, u32_to_bits_le, xor_32_shift};
use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField64};

use crate::air::Blake2sAir;
use crate::columns::QuarterRound;
use crate::constants::{iv, ROUNDS, SIGMA, U32_LIMBS};
use crate::Blake2sState;

pub const STEPS: usize = 2 * ROUNDS;
pub const ROWS_PER_HASH: usize = STEPS + 2;
/// BLAKE2s parameter word 0: 32-byte digest, no key, fanout 1, depth 1.
pub const PARAM0: u32 = 0x0101_0020;
/// t0 = 64 bytes, t1 = 0, f0 = last block, f1 = 0.
pub const TF: [u32; 4] = [64, 0, u32::MAX, 0];

const STATE: usize = size_of::<Blake2sState<u8>>();

/// A state's 272 columns put to another use on the final rows.
#[repr(C)]
pub struct Spare<T> {
    pub x: [[T; 32]; 4],
    pub y: [[T; 32]; 4],
    pub unused: [T; 16],
}

#[repr(C)]
pub struct RowCols<T> {
    /// the state before this row's step
    pub state: Blake2sState<T>,
    /// halfway through the step's G functions
    pub prime: Blake2sState<T>,
    pub m: [[T; U32_LIMBS]; 16],
    /// the step's eight message words, in the order its G functions take them
    pub m_step: [[T; U32_LIMBS]; 8],
    pub p: [[T; U32_LIMBS]; 4],
    /// on step s < 16, the bits of message word s: the message limbs are 16-bit
    pub m_bits: [T; 32],
}

pub const NUM_ROW_COLS: usize = size_of::<RowCols<u8>>();
const M_AT: usize = 2 * STATE;
const P_AT: usize = M_AT + 32 + 16;

fn cast<A, B>(a: &A) -> &B {
    debug_assert_eq!(size_of::<A>(), size_of::<B>());
    unsafe { &*(a as *const A as *const B) }
}
fn cast_mut<A, B>(a: &mut A) -> &mut B {
    debug_assert_eq!(size_of::<A>(), size_of::<B>());
    unsafe { &mut *(a as *mut A as *mut B) }
}

impl<T> RowCols<T> {
    /// First final row, halfway columns: x = bits of v[8..12], y = lo = v[0..4] xor v[8..12].
    pub fn fin_a(&self) -> &Spare<T> {
        cast(&self.prime)
    }
    /// Second final row, state columns: x = hi = v[4..8] xor v[12..16], y = digest words 4..8 = h[4..8] xor hi.
    pub fn fin_b_state(&self) -> &Spare<T> {
        cast(&self.state)
    }
    /// Second final row, halfway columns: x = bits of h[4..8], y = lo, copied from the first final row.
    pub fn fin_b_prime(&self) -> &Spare<T> {
        cast(&self.prime)
    }
}

impl<T> Borrow<RowCols<T>> for [T] {
    fn borrow(&self) -> &RowCols<T> {
        debug_assert_eq!(self.len(), NUM_ROW_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<RowCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<RowCols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut RowCols<T> {
        debug_assert_eq!(self.len(), NUM_ROW_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<RowCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

/// A row's selectors, as expressions of the caller's preprocessed columns.
pub struct RowSelectors<E> {
    /// a hash's first row (and every padding row)
    pub first: E,
    /// a column step / a diagonal step: its output is the next row's state
    pub col_step: E,
    pub diag_step: E,
    /// the next row belongs to the same hash
    pub same: E,
    pub fin_a: E,
    /// a hash's last row, where its digest is
    pub last: E,
    /// one-hot: which step this row is
    pub step: [E; STEPS],
}

pub const NUM_SELECTORS: usize = 6 + STEPS;
/// The positions of `same` and `last` in `selectors_vec`.
pub const SEL_SAME: usize = 3;
pub const SEL_LAST: usize = 5;

impl<E: Clone> RowSelectors<E> {
    pub fn from_slice(s: &[E]) -> Self {
        RowSelectors {
            first: s[0].clone(),
            col_step: s[1].clone(),
            diag_step: s[2].clone(),
            same: s[SEL_SAME].clone(),
            fin_a: s[4].clone(),
            last: s[SEL_LAST].clone(),
            step: array::from_fn(|k| s[6 + k].clone()),
        }
    }
}

/// The selectors of row `r` of a hash, or of a padding row (`None`), as 0/1 values in `from_slice` order.
pub fn selectors_vec(r: Option<usize>) -> Vec<u32> {
    let mut v = alloc::vec![0u32; NUM_SELECTORS];
    match r {
        None => v[0] = 1,
        Some(r) => {
            v[0] = (r == 0) as u32;
            v[1] = (r < STEPS && r % 2 == 0) as u32;
            v[2] = (r < STEPS && r % 2 == 1) as u32;
            v[SEL_SAME] = (r + 1 < ROWS_PER_HASH) as u32;
            v[4] = (r == STEPS) as u32;
            v[SEL_LAST] = (r == STEPS + 1) as u32;
            if r < STEPS {
                v[6 + r] = 1;
            }
        }
    }
    v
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

/// Message word index taken at position j (of 8) of step s.
fn step_word(s: usize, j: usize) -> usize {
    SIGMA[s / 2][8 * (s % 2) + j]
}

fn pack_xor_const<AB: AirBuilder>(bits: &[AB::Var], c: u32) -> AB::Expr {
    bits.iter().enumerate().rev().fold(AB::Expr::ZERO, |acc, (j, &b)| {
        let v: AB::Expr = if (c >> j) & 1 == 1 { AB::Expr::ONE - b.into() } else { b.into() };
        acc.double() + v
    })
}

/// Limb i (of 16) of the digest, on a hash's last row: a linear expression.
pub fn digest_limb<AB: AirBuilder>(local: &RowCols<AB::Var>, i: usize) -> AB::Expr {
    let (w, h) = (i / 2, i % 2);
    if w < 4 {
        let c = chaining_value([0; 4])[w];
        pack_xor_const::<AB>(&local.fin_b_prime().y[w][16 * h..16 * h + 16], c >> (16 * h))
    } else {
        pack_bits_le(local.fin_b_state().y[w - 4][16 * h..16 * h + 16].iter().copied())
    }
}

/// The columns these constraints read on the next row: its state, the halfway columns that take the copy of lo,
/// the message and the parameters.
pub fn next_row_columns() -> Vec<usize> {
    let lo = STATE + 128..STATE + 256;
    (0..STATE).chain(lo).chain(M_AT..M_AT + 32).chain(P_AT..P_AT + 8).collect()
}

/// The constraints of one row; `next` is the following row.
pub fn eval_row<AB: AirBuilder>(builder: &mut AB, local: &RowCols<AB::Var>, next: &RowCols<AB::Var>, s: &RowSelectors<AB::Expr>) {
    // the step's message words
    for j in 0..8 {
        for l in 0..U32_LIMBS {
            let mut want = AB::Expr::ZERO;
            for k in 0..STEPS {
                want += s.step[k].clone() * local.m[step_word(k, j)][l].into();
            }
            builder.assert_eq(local.m_step[j][l], want);
        }
    }
    // the message limbs are 16-bit
    builder.assert_bools(local.m_bits);
    for k in 0..16 {
        for l in 0..U32_LIMBS {
            let packed = pack_bits_le(local.m_bits[16 * l..16 * l + 16].iter().copied());
            builder.when(s.step[k].clone()).assert_eq(packed, local.m[k][l]);
        }
    }

    let m_vec: [[AB::Expr; 2]; 8] = local.m_step.map(|w| w.map(Into::into));
    let (st, pr, out) = (&local.state, &local.prime, &next.state);
    // the column step runs G on each column, the diagonal step on each diagonal
    for (diagonal, sel) in [(false, &s.col_step), (true, &s.diag_step)] {
        let mut b = builder.when(sel.clone());
        for i in 0..4 {
            let k = if diagonal { [i, (i + 1) % 4, (i + 2) % 4, (i + 3) % 4] } else { [i; 4] };
            let q = QuarterRound {
                a: &st.row0[k[0]],
                b: &st.row1[k[1]],
                c: &st.row2[k[2]],
                d: &st.row3[k[3]],
                m_two_i: &m_vec[2 * i],
                a_prime: &pr.row0[k[0]],
                b_prime: &pr.row1[k[1]],
                c_prime: &pr.row2[k[2]],
                d_prime: &pr.row3[k[3]],
                m_two_i_plus_one: &m_vec[2 * i + 1],
                a_output: &out.row0[k[0]],
                b_output: &out.row1[k[1]],
                c_output: &out.row2[k[2]],
                d_output: &out.row3[k[3]],
            };
            Blake2sAir {}.quarter_round_function(&mut b, &q);
        }
    }
    // the first row starts from h and IV
    {
        let h = chaining_value([0; 4]);
        let mut b = builder.when(s.first.clone());
        for w in 0..4 {
            b.assert_bools(st.row1[w]);
            b.assert_eq(st.row0[w][0], AB::Expr::from_u32(h[w] & 0xffff));
            b.assert_eq(st.row0[w][1], AB::Expr::from_u32(h[w] >> 16));
            b.assert_eq(st.row2[w][0], AB::Expr::from_u32(iv(w) & 0xffff));
            b.assert_eq(st.row2[w][1], AB::Expr::from_u32(iv(w) >> 16));
            for l in 0..U32_LIMBS {
                b.assert_eq(pack_xor_const::<AB>(&st.row1[w][16 * l..16 * l + 16], iv(4 + w) >> (16 * l)), local.p[w][l]);
            }
            let c = iv(4 + w) ^ TF[w];
            for (j, &bit) in st.row3[w].iter().enumerate() {
                b.assert_eq(bit, AB::Expr::from_bool((c >> j) & 1 == 1));
            }
        }
    }
    // within a hash, the message and parameters stay
    {
        let mut b = builder.when(s.same.clone());
        for (x, y) in local.m.iter().flatten().zip(next.m.iter().flatten()) {
            b.assert_eq(*y, *x);
        }
        for (x, y) in local.p.iter().flatten().zip(next.p.iter().flatten()) {
            b.assert_eq(*y, *x);
        }
    }
    // first final row (state = v): lo = v[0..4] xor v[8..12]; hi = v[4..8] xor v[12..16] goes to the next row
    {
        let f = local.fin_a();
        let nb = next.fin_b_state();
        let np = next.fin_b_prime();
        let mut b = builder.when(s.fin_a.clone());
        for w in 0..4 {
            b.assert_bools(f.y[w]);
            for l in 0..U32_LIMBS {
                b.assert_eq(pack_bits_le(f.x[w][16 * l..16 * l + 16].iter().copied()), st.row2[w][l]);
            }
            // v0 = lo xor v2 (and v2's bits are bits)
            xor_32_shift(&mut b, &st.row0[w], &f.y[w], &f.x[w], 0);
            for j in 0..32 {
                let (x, y): (AB::Expr, AB::Expr) = (st.row1[w][j].into(), st.row3[w][j].into());
                b.assert_eq(nb.x[w][j], x.xor(&y));
                b.assert_eq(np.y[w][j], f.y[w][j]);
            }
        }
    }
    // the last row: digest words 4..8 = h[4..8] xor hi
    {
        let (fs, fp) = (local.fin_b_state(), local.fin_b_prime());
        let mut b = builder.when(s.last.clone());
        for w in 0..4 {
            b.assert_bools(fp.x[w]);
            for l in 0..U32_LIMBS {
                b.assert_eq(pack_xor_const::<AB>(&fp.x[w][16 * l..16 * l + 16], iv(4 + w) >> (16 * l)), local.p[w][l]);
            }
            for j in 0..32 {
                let (x, y): (AB::Expr, AB::Expr) = (fp.x[w][j].into(), fs.x[w][j].into());
                b.assert_eq(fs.y[w][j], x.xor(&y));
            }
        }
    }
}

fn limbs<F: PrimeField64>(x: u32) -> [F; 2] {
    [F::from_u16(x as u16), F::from_u16((x >> 16) as u16)]
}

fn save<F: PrimeField64>(s: &mut Blake2sState<F>, v: &[[u32; 4]; 4]) {
    s.row0 = array::from_fn(|i| limbs(v[0][i]));
    s.row1 = array::from_fn(|i| u32_to_bits_le(v[1][i]));
    s.row2 = array::from_fn(|i| limbs(v[2][i]));
    s.row3 = array::from_fn(|i| u32_to_bits_le(v[3][i]));
}

fn half_g(a: u32, b: u32, c: u32, d: u32, m: u32, second: bool) -> (u32, u32, u32, u32) {
    let (r1, r2) = if second { (8, 7) } else { (16, 12) };
    let a = a.wrapping_add(b).wrapping_add(m);
    let d = (d ^ a).rotate_right(r1);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_right(r2);
    (a, b, c, d)
}

/// One step on `state`; returns the halfway state.
fn step(state: &mut [[u32; 4]; 4], words: &[u32; 8], diagonal: bool) -> [[u32; 4]; 4] {
    let mut prime = *state;
    for i in 0..4 {
        let k = if diagonal { [i, (i + 1) % 4, (i + 2) % 4, (i + 3) % 4] } else { [i; 4] };
        let (a, b, c, d) = half_g(state[0][k[0]], state[1][k[1]], state[2][k[2]], state[3][k[3]], words[2 * i], false);
        (prime[0][k[0]], prime[1][k[1]], prime[2][k[2]], prime[3][k[3]]) = (a, b, c, d);
        let (a, b, c, d) = half_g(a, b, c, d, words[2 * i + 1], true);
        (state[0][k[0]], state[1][k[1]], state[2][k[2]], state[3][k[3]]) = (a, b, c, d);
    }
    prime
}

fn start(p: [u32; 4]) -> [[u32; 4]; 4] {
    let h = chaining_value(p);
    [[h[0], h[1], h[2], h[3]], [h[4], h[5], h[6], h[7]], [iv(0), iv(1), iv(2), iv(3)], array::from_fn(|i| iv(4 + i) ^ TF[i])]
}

/// Fill the `ROWS_PER_HASH` rows of one hash of message m with salt and personalization p. Returns the digest.
pub fn fill_hash<F: PrimeField64>(rows: &mut [&mut RowCols<F>], m: &[u32; 16], p: [u32; 4]) -> [u32; 8] {
    assert_eq!(rows.len(), ROWS_PER_HASH);
    let h = chaining_value(p);
    let mut state = start(p);
    for (r, row) in rows.iter_mut().enumerate() {
        row.m = array::from_fn(|i| limbs(m[i]));
        row.p = array::from_fn(|i| limbs(p[i]));
        if r < STEPS {
            save(&mut row.state, &state);
            let words: [u32; 8] = array::from_fn(|j| m[step_word(r, j)]);
            row.m_step = array::from_fn(|j| limbs(words[j]));
            if r < 16 {
                row.m_bits = u32_to_bits_le(m[r]);
            }
            let prime = step(&mut state, &words, r % 2 == 1);
            save(&mut row.prime, &prime);
        }
    }
    let lo: [u32; 4] = array::from_fn(|i| state[0][i] ^ state[2][i]);
    let hi: [u32; 4] = array::from_fn(|i| state[1][i] ^ state[3][i]);
    {
        let a = &mut *rows[STEPS];
        save(&mut a.state, &state);
        let f: &mut Spare<F> = cast_mut(&mut a.prime);
        f.x = array::from_fn(|i| u32_to_bits_le(state[2][i]));
        f.y = array::from_fn(|i| u32_to_bits_le(lo[i]));
    }
    {
        let b = &mut *rows[STEPS + 1];
        let fs: &mut Spare<F> = cast_mut(&mut b.state);
        fs.x = array::from_fn(|i| u32_to_bits_le(hi[i]));
        fs.y = array::from_fn(|i| u32_to_bits_le(h[4 + i] ^ hi[i]));
        let fp: &mut Spare<F> = cast_mut(&mut b.prime);
        fp.x = array::from_fn(|i| u32_to_bits_le(h[4 + i]));
        fp.y = array::from_fn(|i| u32_to_bits_le(lo[i]));
    }
    array::from_fn(|i| if i < 4 { h[i] ^ lo[i] } else { h[i] ^ hi[i - 4] })
}

/// A padding row: the starting state of hashing with p = 0, on its own.
pub fn fill_padding<F: PrimeField64>(row: &mut RowCols<F>) {
    save(&mut row.state, &start([0; 4]));
    row.m = array::from_fn(|_| limbs(0));
    row.p = array::from_fn(|_| limbs(0));
}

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
    struct Rows;
    const W: usize = NUM_SELECTORS + NUM_ROW_COLS;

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
            let sel: Vec<AB::Expr> = l[..NUM_SELECTORS].iter().map(|&x| x.into()).collect();
            let local: &RowCols<AB::Var> = l[NUM_SELECTORS..].borrow();
            let next: &RowCols<AB::Var> = n[NUM_SELECTORS..].borrow();
            eval_row(builder, local, next, &RowSelectors::from_slice(&sel));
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
            let mut cols: Vec<&mut RowCols<F>> =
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

    fn reference(m: &[u32; 16], p: [u32; 4]) -> Vec<u8> {
        use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
        let msg: Vec<u8> = m.iter().flat_map(|w| w.to_le_bytes()).collect();
        let salt: Vec<u8> = p[..2].iter().flat_map(|w| w.to_le_bytes()).collect();
        let pers: Vec<u8> = p[2..].iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut h = blake2::Blake2sVarCore::new_with_params(&salt, &pers, 0, 32);
        let mut buf = Buffer::<blake2::Blake2sVarCore>::default();
        buf.digest_blocks(&msg, |b| h.update_blocks(b));
        let mut out = Default::default();
        h.finalize_variable_core(&mut buf, &mut out);
        out[..32].to_vec()
    }

    #[test]
    fn rows_match_blake2s_with_salt_and_personalization() {
        let m: [u32; 16] = core::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
        let msgs = [(m, [5u32, 7, 8, 9]), (m, [1, 2, 3, 4])];
        let (trace, digests) = table(&msgs, 64);
        p3_air::check_constraints(&Rows, &trace, &[]);
        for ((m, p), d) in msgs.iter().zip(&digests) {
            let got: Vec<u8> = d.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(got, reference(m, *p));
        }
        // the digest on the last row of the first hash
        let row = trace.row_slice(ROWS_PER_HASH - 1).unwrap();
        let cols: &RowCols<F> = row[NUM_SELECTORS..].borrow();
        let word = |bits: &[F]| bits.iter().enumerate().fold(0u32, |a, (j, b)| a | (((*b == F::ONE) as u32) << j));
        for w in 0..8 {
            let x = if w < 4 { word(&cols.fin_b_prime().y[w]) ^ chaining_value([0; 4])[w] } else { word(&cols.fin_b_state().y[w - 4]) };
            assert_eq!(x, digests[0][w], "word {w}");
        }
    }

    #[test]
    #[should_panic]
    fn a_message_limb_out_of_range_is_refused() {
        // limb 0 of word 3 up by 2^16 and limb 1 down by 1: the same 32-bit word, but not 16-bit limbs
        let (mut trace, _) = table(&[([3; 16], [0; 4])], 32);
        let at = NUM_SELECTORS + M_AT + 3 * 2;
        for row in 0..ROWS_PER_HASH {
            trace.values[row * W + at] += F::from_u32(1 << 16);
            trace.values[row * W + at + 1] -= F::ONE;
        }
        p3_air::check_constraints(&Rows, &trace, &[]);
    }

    #[test]
    #[should_panic]
    fn a_wrong_step_is_refused() {
        let (mut trace, _) = table(&[([3; 16], [0; 4])], 32);
        // one bit of the halfway state on step 7
        let at = 7 * W + NUM_SELECTORS + STATE + 100;
        trace.values[at] = F::ONE - trace.values[at];
        p3_air::check_constraints(&Rows, &trace, &[]);
    }

    #[test]
    #[should_panic]
    fn a_wrong_digest_is_refused() {
        let (mut trace, _) = table(&[([3; 16], [0; 4])], 32);
        // one bit of digest word 5 on the last row
        let at = (ROWS_PER_HASH - 1) * W + NUM_SELECTORS + 128 + 32 + 3;
        trace.values[at] = F::ONE - trace.values[at];
        p3_air::check_constraints(&Rows, &trace, &[]);
    }
}
