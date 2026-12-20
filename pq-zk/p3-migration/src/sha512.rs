//! The SHA-512 compression function, one round a row, 128 rows a compression.
//!
//! The same layout as the SHA-256 table, with 64-bit words as four 16-bit quarters (low first) and 80 rounds. Rows
//! 80..127 of a compression keep running rounds with a zero round constant, so every constraint holds on every row
//! without a selector: row 79 adds the chaining value to the state and sends (chaining value, block, digest), and
//! row 127 is where the next compression starts.
//!
//! A message word must be 16-bit quarters: the asker sends quarters it has checked. W_1 .. W_79 are decomposed into
//! bits here; W_0 is used as given.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts};

pub const BUS: &str = "sha512";
pub const ROUNDS: usize = 80;
/// Rows a compression takes.
pub const PERIOD: usize = 128;

pub const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const W: usize = 64; // bits a word
const Q: usize = 4; // quarters a word

// columns
const A: usize = 0; // a, b, c: 3 x 64 bits
const E: usize = A + 3 * W; // e, f, g
const D: usize = E + 3 * W; // d quarters
const H: usize = D + Q; // h quarters
const NA: usize = H + Q; // new a bits
const NE: usize = NA + W; // new e bits
const CA: usize = NE + W; // new a carries: 3 bits a quarter
const CE: usize = CA + 3 * Q;
const WIN: usize = CE + 3 * Q; // 16 words x 4 quarters
const WB1: usize = WIN + 16 * Q; // bits of W_t+1
const WB14: usize = WB1 + W; // bits of W_t+14
const CW: usize = WB14 + W; // schedule carries: 2 bits a quarter
const HIN: usize = CW + 2 * Q; // chaining value, 8 x 4 quarters
const MSG: usize = HIN + 8 * Q; // block, 16 x 4 quarters
const DIG: usize = MSG + 16 * Q; // digest, 8 x 4 quarters
const DC: usize = DIG + 8 * Q; // digest carries, one bit a quarter
const DB: usize = DC + 8 * Q; // digest bytes, 64
const ACTIVE: usize = DB + 64;
const SEND: usize = ACTIVE + 1; // row 79 of an active compression
pub const WIDTH: usize = SEND + 1;

// periodic columns
const P_K: usize = 0; // 4 quarters
const P_FIRST: usize = 4;
const P_LAST: usize = 5; // row 79
const P_END: usize = 6; // row 127
const P_SCHED: usize = 7;

#[derive(Clone, Debug)]
pub struct Sha512 {
    periodic: Vec<Vec<u32>>,
}

impl Default for Sha512 {
    fn default() -> Self {
        let col = |f: &dyn Fn(usize) -> u32| (0..PERIOD).map(f).collect::<Vec<u32>>();
        let k = |r: usize| if r < ROUNDS { K[r] } else { 0 };
        let mut periodic: Vec<Vec<u32>> = (0..Q).map(|j| col(&|r| ((k(r) >> (16 * j)) & 0xffff) as u32)).collect();
        periodic.extend([
            col(&|r| (r == 0) as u32),
            col(&|r| (r == ROUNDS - 1) as u32),
            col(&|r| (r == PERIOD - 1) as u32),
            col(&|r| (r < ROUNDS - 16) as u32),
        ]);
        Sha512 { periodic }
    }
}

impl<F: Field> BaseAir<F> for Sha512 {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Owned(self.periodic.iter().map(|c| c.iter().map(|&v| F::from_u32(v)).collect()).collect())
    }
}

fn xor2<E: PrimeCharacteristicRing>(x: E, y: E) -> E {
    x.clone() + y.clone() - (x * y).double()
}

fn xor3<E: PrimeCharacteristicRing>(x: E, y: E, z: E) -> E {
    xor2(xor2(x, y), z)
}

/// The quarters of the word with these 64 bit expressions.
fn pack<E: PrimeCharacteristicRing>(bits: &[E]) -> Vec<E> {
    bits.chunks(16).map(|b| b.iter().rev().fold(E::ZERO, |acc, x| acc.double() + x.clone())).collect()
}

/// Bits of rotr(x, r0) ^ rotr(x, r1) ^ (rotr or shr)(x, r2).
fn sig<E: PrimeCharacteristicRing>(x: &[E], r: [usize; 3], shift_last: bool) -> Vec<E> {
    (0..W)
        .map(|i| {
            let a = x[(i + r[0]) % W].clone();
            let b = x[(i + r[1]) % W].clone();
            if shift_last && i + r[2] >= W {
                xor2(a, b)
            } else {
                xor3(a, b, x[(i + r[2]) % W].clone())
            }
        })
        .collect()
}

/// Little-endian bits as a number.
fn num<E: PrimeCharacteristicRing>(b: &[E]) -> E {
    b.iter().rev().fold(E::ZERO, |acc, x| acc.double() + x.clone())
}

/// sum of the terms' quarters = out + 2^16 carry, quarter by quarter, each carry into the next; the top carry is
/// dropped (mod 2^64). `carry(j)` is quarter j's carry out; `gate` multiplies every equation.
fn add_check<AB: AirBuilder>(builder: &mut AB, gate: AB::Expr, terms: &[Vec<AB::Expr>], out: &[AB::Expr], carry: impl Fn(usize) -> AB::Expr) {
    let k = AB::Expr::from_u32(1 << 16);
    for j in 0..Q {
        let mut s = terms.iter().fold(AB::Expr::ZERO, |acc, t| acc + t[j].clone());
        if j > 0 {
            s += carry(j - 1);
        }
        builder.assert_zero(gate.clone() * (s - out[j].clone() - carry(j) * k.clone()));
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Sha512 {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let n: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let r = |c: usize, k: usize| l[c..c + k].to_vec();
        let word = |v: &[AB::Expr], w: usize| v[Q * w..Q * w + Q].to_vec();

        for c in (A..D).chain(NA..WIN).chain(WB1..HIN).chain(DC..DB).chain(ACTIVE..WIDTH) {
            builder.assert_bool(l[c].clone());
        }
        let (a, b, c) = (r(A, W), r(A + W, W), r(A + 2 * W, W));
        let (e, f, g) = (r(E, W), r(E + W, W), r(E + 2 * W, W));
        let (d, h) = (r(D, Q), r(H, Q));
        let win = r(WIN, 16 * Q);
        let w0 = word(&win, 0);
        let kt: Vec<AB::Expr> = per[P_K..P_K + Q].to_vec();
        let one = AB::Expr::ONE;

        // the round
        let s1 = pack(&sig(&e, [14, 18, 41], false));
        let ch = pack(&(0..W).map(|i| g[i].clone() + e[i].clone() * (f[i].clone() - g[i].clone())).collect::<Vec<_>>());
        let s0 = pack(&sig(&a, [28, 34, 39], false));
        let maj = pack(
            &(0..W)
                .map(|i| {
                    let (x, y, z) = (a[i].clone(), b[i].clone(), c[i].clone());
                    x.clone() * y.clone() + x.clone() * z.clone() + y.clone() * z.clone() - (x * y * z).double()
                })
                .collect::<Vec<_>>(),
        );
        let t1 = vec![h.clone(), s1, ch, kt, w0.clone()];
        let mut new_e = t1.clone();
        new_e.push(d.clone());
        add_check(builder, one.clone(), &new_e, &pack(&r(NE, W)), |j| num(&l[CE + 3 * j..CE + 3 * j + 3]));
        let mut new_a = t1;
        new_a.extend([s0, maj]);
        add_check(builder, one.clone(), &new_a, &pack(&r(NA, W)), |j| num(&l[CA + 3 * j..CA + 3 * j + 3]));

        // the schedule window's bits
        let wb1 = r(WB1, W);
        let wb14 = r(WB14, W);
        for (bits, w) in [(&wb1, 1), (&wb14, 14)] {
            for (x, y) in pack(bits).into_iter().zip(word(&win, w)) {
                builder.assert_eq(x, y);
            }
        }
        // W_t+16 = sigma1(W_t+14) + W_t+9 + sigma0(W_t+1) + W_t, on rows 0..63
        {
            let terms = vec![pack(&sig(&wb14, [19, 61, 6], true)), word(&win, 9), pack(&sig(&wb1, [1, 8, 7], true)), w0];
            let out = word(&n[WIN..WIN + 16 * Q], 15);
            add_check(builder, per[P_SCHED].clone(), &terms, &out, |j| num(&l[CW + 2 * j..CW + 2 * j + 2]));
        }

        // to the next round of the same compression
        {
            let inside = one.clone() - per[P_END].clone();
            let mut eq = |x: AB::Expr, y: AB::Expr| builder.assert_zero(inside.clone() * (x - y));
            for i in 0..W {
                eq(n[A + i].clone(), l[NA + i].clone());
                eq(n[A + W + i].clone(), a[i].clone());
                eq(n[A + 2 * W + i].clone(), b[i].clone());
                eq(n[E + i].clone(), l[NE + i].clone());
                eq(n[E + W + i].clone(), e[i].clone());
                eq(n[E + 2 * W + i].clone(), f[i].clone());
            }
            let (pc, pg) = (pack(&c), pack(&g));
            for k in 0..Q {
                eq(n[D + k].clone(), pc[k].clone());
                eq(n[H + k].clone(), pg[k].clone());
            }
            for i in 0..15 * Q {
                eq(n[WIN + i].clone(), l[WIN + Q + i].clone());
            }
            for i in HIN..DIG {
                eq(n[i].clone(), l[i].clone());
            }
            eq(n[ACTIVE].clone(), l[ACTIVE].clone());
        }

        // the first round starts from the chaining value and the block
        {
            let first = per[P_FIRST].clone();
            let hin = r(HIN, 8 * Q);
            let mut eq = |x: AB::Expr, y: AB::Expr| builder.assert_zero(first.clone() * (x - y));
            for (bits, w) in [(&a, 0), (&b, 1), (&c, 2), (&e, 4), (&f, 5), (&g, 6)] {
                for (x, y) in pack(bits).into_iter().zip(word(&hin, w)) {
                    eq(x, y);
                }
            }
            for k in 0..Q {
                eq(d[k].clone(), hin[3 * Q + k].clone());
                eq(h[k].clone(), hin[7 * Q + k].clone());
            }
            for i in 0..16 * Q {
                eq(win[i].clone(), l[MSG + i].clone());
            }
        }

        // round 79: digest = chaining value + final state, as bytes
        {
            let last = per[P_LAST].clone();
            let fin = [pack(&r(NA, W)), pack(&a), pack(&b), pack(&c), pack(&r(NE, W)), pack(&e), pack(&f), pack(&g)];
            let db = r(DB, 64);
            for w in 0..8 {
                let terms = vec![word(&l[HIN..], w), fin[w].clone()];
                let out = word(&l[DIG..], w);
                add_check(builder, last.clone(), &terms, &out, |j| l[DC + Q * w + j].clone());
                // big-endian bytes: quarter 3 is bytes 0 and 1
                for j in 0..Q {
                    let (hi, lo) = (db[8 * w + 2 * (3 - j)].clone(), db[8 * w + 2 * (3 - j) + 1].clone());
                    builder.assert_eq(out[j].clone(), hi * AB::Expr::from_u32(256) + lo);
                }
            }
            builder.assert_eq(l[SEND].clone(), last * l[ACTIVE].clone());
            bytes::send(builder, &db);
            let msg: Vec<AB::Expr> = l[HIN..DC].to_vec();
            builder.push_interaction(BUS, msg, Count::bounded(l[SEND].clone(), 1));
        }
    }
}

/// One compression to prove: the chaining value and the block as words.
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub h: [u64; 8],
    pub m: [u64; 16],
}

fn quarters(w: u64) -> [u64; 4] {
    core::array::from_fn(|j| (w >> (16 * j)) & 0xffff)
}

fn s_0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
fn s_1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

fn schedule(m: &[u64; 16]) -> [u64; PERIOD + 16] {
    let mut w = [0u64; PERIOD + 16];
    w[..16].copy_from_slice(m);
    for t in 16..ROUNDS {
        w[t] = s_1(w[t - 2]).wrapping_add(w[t - 7]).wrapping_add(s_0(w[t - 15])).wrapping_add(w[t - 16]);
    }
    w
}

fn k_at(t: usize) -> u64 {
    if t < ROUNDS {
        K[t]
    } else {
        0
    }
}

/// One round's terms: (new e terms, new a terms).
fn terms(s: [u64; 8], k: u64, w: u64) -> (Vec<u64>, Vec<u64>) {
    let [a, b, c, d, e, f, g, h] = s;
    let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
    let ch = (e & f) ^ (!e & g);
    let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
    let maj = (a & b) ^ (a & c) ^ (b & c);
    let t1 = [h, big_s1, ch, k, w];
    (t1.iter().copied().chain([d]).collect(), t1.iter().copied().chain([big_s0, maj]).collect())
}

fn round(s: [u64; 8], k: u64, w: u64) -> [u64; 8] {
    let (ne, na) = terms(s, k, w);
    let fold = |v: &[u64]| v.iter().fold(0u64, |x, &y| x.wrapping_add(y));
    [fold(&na), s[0], s[1], s[2], fold(&ne), s[4], s[5], s[6]]
}

/// The compression function.
pub fn compress(h: [u64; 8], m: [u64; 16]) -> [u64; 8] {
    let w = schedule(&m);
    let mut s = h;
    for t in 0..ROUNDS {
        s = round(s, K[t], w[t]);
    }
    core::array::from_fn(|i| h[i].wrapping_add(s[i]))
}

/// Carries out of each quarter of adding the words `terms`.
fn carries(terms: &[u64]) -> [u64; 4] {
    let mut c = [0u64; 4];
    let mut carry = 0;
    for (j, cj) in c.iter_mut().enumerate() {
        let s: u64 = terms.iter().map(|&t| (t >> (16 * j)) & 0xffff).sum::<u64>() + carry;
        carry = s >> 16;
        *cj = carry;
    }
    c
}

/// The trace for `jobs` (padded with compressions of zeros to a power of two of rows, at least `min_rows`) and
/// each job's digest.
pub fn trace<F: Field>(jobs: &[Job], min_rows: usize, counts: &mut ByteCounts) -> (RowMajorMatrix<F>, Vec<[u64; 8]>) {
    let rows = (jobs.len().max(1) * PERIOD).next_power_of_two().max(min_rows);
    let mut v = F::zero_vec(rows * WIDTH);
    let mut digests = vec![];
    for (j, row_block) in v.chunks_mut(PERIOD * WIDTH).enumerate() {
        let (job, active) = match jobs.get(j) {
            Some(job) => (*job, true),
            None => (Job { h: [0; 8], m: [0; 16] }, false),
        };
        let w = schedule(&job.m);
        let digest = compress(job.h, job.m);
        if active {
            digests.push(digest);
        }
        let mut s = job.h;
        for (t, row) in row_block.chunks_mut(WIDTH).enumerate() {
            let put_n = |row: &mut [F], at: usize, x: u64, n: usize| (0..n).for_each(|i| row[at + i] = F::from_u64((x >> i) & 1));
            let put_q = |row: &mut [F], at: usize, x: u64| quarters(x).iter().enumerate().for_each(|(i, &q)| row[at + i] = F::from_u64(q));
            let [a, b, c, d, e, f, g, h] = s;
            for (at, x) in [(A, a), (A + W, b), (A + 2 * W, c), (E, e), (E + W, f), (E + 2 * W, g)] {
                put_n(row, at, x, W);
            }
            put_q(row, D, d);
            put_q(row, H, h);
            let (ne_terms, na_terms) = terms(s, k_at(t), w[t]);
            let ns = round(s, k_at(t), w[t]);
            put_n(row, NA, ns[0], W);
            put_n(row, NE, ns[4], W);
            for (q, (ca, ce)) in carries(&na_terms).iter().zip(carries(&ne_terms)).enumerate() {
                put_n(row, CA + 3 * q, *ca, 3);
                put_n(row, CE + 3 * q, ce, 3);
            }
            for i in 0..16 {
                put_q(row, WIN + Q * i, w[t + i]);
            }
            put_n(row, WB1, w[t + 1], W);
            put_n(row, WB14, w[t + 14], W);
            if t < ROUNDS - 16 {
                for (q, cw) in carries(&[s_1(w[t + 14]), w[t + 9], s_0(w[t + 1]), w[t]]).iter().enumerate() {
                    put_n(row, CW + 2 * q, *cw, 2);
                }
            }
            for i in 0..8 {
                put_q(row, HIN + Q * i, job.h[i]);
            }
            for i in 0..16 {
                put_q(row, MSG + Q * i, job.m[i]);
            }
            let mut db = [0u8; 64];
            if t == ROUNDS - 1 {
                for i in 0..8 {
                    put_q(row, DIG + Q * i, digest[i]);
                    for (q, dc) in carries(&[job.h[i], ns[i]]).iter().enumerate() {
                        row[DC + Q * i + q] = F::from_u64(*dc);
                    }
                    db[8 * i..8 * i + 8].copy_from_slice(&digest[i].to_be_bytes());
                }
                for (i, &x) in db.iter().enumerate() {
                    row[DB + i] = F::from_u8(x);
                }
                row[SEND] = F::from_bool(active);
            }
            counts.add(&db);
            row[ACTIVE] = F::from_bool(active);
            s = ns;
        }
    }
    (RowMajorMatrix::new(v, WIDTH), digests)
}

/// A job's message on the bus: (chaining value, block, digest) as quarters.
pub fn message<F: Field>(job: &Job, digest: &[u64; 8]) -> Vec<F> {
    job.h.iter().chain(&job.m).chain(digest).flat_map(|&w| quarters(w)).map(F::from_u64).collect()
}

/// Big-endian words of 128 bytes.
pub fn words(b: &[u8]) -> [u64; 16] {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

/// SHA-512 of `msg`, as the table's compressions: the padded blocks and the chaining value before each.
pub fn jobs(msg: &[u8]) -> (Vec<Job>, [u64; 8]) {
    let mut m = msg.to_vec();
    m.push(0x80);
    while m.len() % 128 != 112 {
        m.push(0);
    }
    m.extend((msg.len() as u128 * 8).to_be_bytes());
    let mut h = IV;
    let mut out = vec![];
    for blk in m.chunks(128) {
        let job = Job { h, m: words(blk) };
        h = compress(h, job.m);
        out.push(job);
    }
    (out, h)
}
