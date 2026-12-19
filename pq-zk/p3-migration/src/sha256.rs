//! The SHA-256 compression function, one round a row, 64 rows a compression.
//!
//! Words are big-endian, as SHA-256 reads bytes, and travel as 16-bit halves (lo, hi). A row holds the bits of
//! a, b, c and e, f, g, the halves of d and h, the round's new a and e as bits, and a window of the message schedule:
//! W_t .. W_t+15 as halves, with the bits of W_t+1 and W_t+14 for sigma0 and sigma1. Round t of the next row takes
//! the shifted state; rows 0..47 also make W_t+16. The chaining value and the block stay the same over a
//! compression's rows, and its last row adds the chaining value to the final state (the digest, range-checked as
//! bytes) and sends (chaining value, block, digest) on the bus.
//!
//! A message word must be 16-bit halves: the asker sends halves it has checked (bytes or digests of this table).
//! W_1 .. W_63 are decomposed into bits here; W_0 is used as given.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts};

pub const BUS: &str = "sha256";
pub const ROUNDS: usize = 64;

pub const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// columns
const A: usize = 0; // a, b, c: 3 x 32 bits
const E: usize = A + 96; // e, f, g
const D: usize = E + 96; // d halves
const H: usize = D + 2; // h halves
const NA: usize = H + 2; // new a bits
const NE: usize = NA + 32; // new e bits
const CA: usize = NE + 32; // new a carries lo, hi: 3 bits each
const CE: usize = CA + 6;
const WIN: usize = CE + 6; // 16 words x 2 halves
const WB1: usize = WIN + 32; // bits of W_t+1
const WB14: usize = WB1 + 32; // bits of W_t+14
const CW: usize = WB14 + 32; // schedule carries lo, hi: 2 bits each
const HIN: usize = CW + 4; // chaining value, 8 x 2 halves
const MSG: usize = HIN + 16; // block, 16 x 2 halves
const DIG: usize = MSG + 32; // digest, 8 x 2 halves
const DC: usize = DIG + 16; // digest carries, 8 x (lo, hi) bits
const DB: usize = DC + 16; // digest bytes, 32
const ACTIVE: usize = DB + 32;
const SEND: usize = ACTIVE + 1; // last row of an active compression
pub const WIDTH: usize = SEND + 1;

// periodic columns
const P_KLO: usize = 0;
const P_KHI: usize = 1;
const P_FIRST: usize = 2;
const P_LAST: usize = 3;
const P_SCHED: usize = 4;

#[derive(Clone, Debug)]
pub struct Sha256 {
    periodic: Vec<Vec<u32>>,
}

impl Default for Sha256 {
    fn default() -> Self {
        let col = |f: &dyn Fn(usize) -> u32| (0..ROUNDS).map(f).collect::<Vec<u32>>();
        Sha256 {
            periodic: vec![
                col(&|r| K[r] & 0xffff),
                col(&|r| K[r] >> 16),
                col(&|r| (r == 0) as u32),
                col(&|r| (r == ROUNDS - 1) as u32),
                col(&|r| (r < 48) as u32),
            ],
        }
    }
}

impl<F: Field> BaseAir<F> for Sha256 {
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

/// (lo, hi) of the word with these 32 bit expressions.
fn pack<E: PrimeCharacteristicRing>(bits: &[E]) -> [E; 2] {
    let half = |b: &[E]| b.iter().rev().fold(E::ZERO, |acc, x| acc.double() + x.clone());
    [half(&bits[..16]), half(&bits[16..])]
}

/// Bits of rotr(x, r0) ^ rotr(x, r1) ^ (rotr or shr)(x, r2).
fn sig<E: PrimeCharacteristicRing>(x: &[E], r: [usize; 3], shift_last: bool) -> Vec<E> {
    (0..32)
        .map(|i| {
            let a = x[(i + r[0]) % 32].clone();
            let b = x[(i + r[1]) % 32].clone();
            if shift_last && i + r[2] >= 32 {
                xor2(a, b)
            } else {
                xor3(a, b, x[(i + r[2]) % 32].clone())
            }
        })
        .collect()
}

/// sum of halves terms (+ carry in) = packed result + 2^16 carry out, low then high half.
fn add_check<AB: AirBuilder>(builder: &mut AB, terms: &[[AB::Expr; 2]], out: [AB::Expr; 2], c_lo: AB::Expr, c_hi: AB::Expr) {
    let k = AB::Expr::from_u32(1 << 16);
    let lo = terms.iter().fold(AB::Expr::ZERO, |acc, t| acc + t[0].clone());
    let hi = terms.iter().fold(AB::Expr::ZERO, |acc, t| acc + t[1].clone());
    builder.assert_eq(lo, out[0].clone() + c_lo.clone() * k.clone());
    builder.assert_eq(hi + c_lo, out[1].clone() + c_hi * k);
}

fn bits3<E: PrimeCharacteristicRing>(b: &[E]) -> E {
    b[0].clone() + b[1].clone().double() + b[2].clone() * E::from_u32(4)
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Sha256 {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let n: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let r = |c: usize, k: usize| l[c..c + k].to_vec();
        let half2 = |v: &[AB::Expr], w: usize| [v[2 * w].clone(), v[2 * w + 1].clone()];

        for c in (A..D).chain(NA..WIN).chain(WB1..HIN).chain(DC..DB).chain(ACTIVE..WIDTH) {
            builder.assert_bool(l[c].clone());
        }
        let (a, b, c) = (r(A, 32), r(A + 32, 32), r(A + 64, 32));
        let (e, f, g) = (r(E, 32), r(E + 32, 32), r(E + 64, 32));
        let (d, h) = ([l[D].clone(), l[D + 1].clone()], [l[H].clone(), l[H + 1].clone()]);
        let win = r(WIN, 32);
        let w0 = half2(&win, 0);
        let kt = [per[P_KLO].clone(), per[P_KHI].clone()];

        // the round
        let s1 = pack(&sig(&e, [6, 11, 25], false));
        let ch = pack(&(0..32).map(|i| g[i].clone() + e[i].clone() * (f[i].clone() - g[i].clone())).collect::<Vec<_>>());
        let s0 = pack(&sig(&a, [2, 13, 22], false));
        let maj = pack(
            &(0..32)
                .map(|i| {
                    let (x, y, z) = (a[i].clone(), b[i].clone(), c[i].clone());
                    x.clone() * y.clone() + x.clone() * z.clone() + y.clone() * z.clone() - (x * y * z).double()
                })
                .collect::<Vec<_>>(),
        );
        let t1 = [h.clone(), s1, ch, kt, w0.clone()];
        let mut new_e = t1.to_vec();
        new_e.push(d.clone());
        add_check(builder, &new_e, pack(&r(NE, 32)), bits3(&r(CE, 3)), bits3(&r(CE + 3, 3)));
        let mut new_a = t1.to_vec();
        new_a.extend([s0, maj]);
        add_check(builder, &new_a, pack(&r(NA, 32)), bits3(&r(CA, 3)), bits3(&r(CA + 3, 3)));

        // the schedule window's bits
        let wb1 = r(WB1, 32);
        let wb14 = r(WB14, 32);
        for (bits, w) in [(&wb1, 1), (&wb14, 14)] {
            let p = pack(bits);
            builder.assert_eq(p[0].clone(), win[2 * w].clone());
            builder.assert_eq(p[1].clone(), win[2 * w + 1].clone());
        }
        // W_t+16 = sigma1(W_t+14) + W_t+9 + sigma0(W_t+1) + W_t, on rows 0..47
        {
            let sched = per[P_SCHED].clone();
            let k = AB::Expr::from_u32(1 << 16);
            let terms = [pack(&sig(&wb14, [17, 19, 10], true)), half2(&win, 9), pack(&sig(&wb1, [7, 18, 3], true)), w0];
            let lo = terms.iter().fold(AB::Expr::ZERO, |acc, t| acc + t[0].clone());
            let hi = terms.iter().fold(AB::Expr::ZERO, |acc, t| acc + t[1].clone());
            let (c_lo, c_hi) = (l[CW].clone() + l[CW + 1].clone().double(), l[CW + 2].clone() + l[CW + 3].clone().double());
            let out = half2(&n[WIN..WIN + 32], 15);
            builder.assert_zero(sched.clone() * (lo - out[0].clone() - c_lo.clone() * k.clone()));
            builder.assert_zero(sched * (hi + c_lo - out[1].clone() - c_hi * k));
        }

        // to the next round of the same compression
        {
            let inside = AB::Expr::ONE - per[P_LAST].clone();
            let mut eq = |x: AB::Expr, y: AB::Expr| builder.assert_zero(inside.clone() * (x - y));
            for i in 0..32 {
                eq(n[A + i].clone(), l[NA + i].clone());
                eq(n[A + 32 + i].clone(), a[i].clone());
                eq(n[A + 64 + i].clone(), b[i].clone());
                eq(n[E + i].clone(), l[NE + i].clone());
                eq(n[E + 32 + i].clone(), e[i].clone());
                eq(n[E + 64 + i].clone(), f[i].clone());
            }
            let (pc, pg) = (pack(&c), pack(&g));
            for k in 0..2 {
                eq(n[D + k].clone(), pc[k].clone());
                eq(n[H + k].clone(), pg[k].clone());
            }
            for i in 0..30 {
                eq(n[WIN + i].clone(), l[WIN + 2 + i].clone());
            }
            for i in HIN..DIG {
                eq(n[i].clone(), l[i].clone());
            }
            eq(n[ACTIVE].clone(), l[ACTIVE].clone());
        }

        // the first round starts from the chaining value and the block
        {
            let first = per[P_FIRST].clone();
            let hin = r(HIN, 16);
            let mut eq = |x: AB::Expr, y: AB::Expr| builder.assert_zero(first.clone() * (x - y));
            for (bits, w) in [(&a, 0), (&b, 1), (&c, 2), (&e, 4), (&f, 5), (&g, 6)] {
                let p = pack(bits);
                eq(p[0].clone(), hin[2 * w].clone());
                eq(p[1].clone(), hin[2 * w + 1].clone());
            }
            for k in 0..2 {
                eq(d[k].clone(), hin[6 + k].clone());
                eq(h[k].clone(), hin[14 + k].clone());
            }
            for i in 0..32 {
                eq(win[i].clone(), l[MSG + i].clone());
            }
        }

        // the last round: digest = chaining value + final state, as bytes
        {
            let last = per[P_LAST].clone();
            let k = AB::Expr::from_u32(1 << 16);
            let fin = [pack(&r(NA, 32)), pack(&a), pack(&b), pack(&c), pack(&r(NE, 32)), pack(&e), pack(&f), pack(&g)];
            let db = r(DB, 32);
            for w in 0..8 {
                let (hl, hh) = (l[HIN + 2 * w].clone(), l[HIN + 2 * w + 1].clone());
                let (ol, oh) = (l[DIG + 2 * w].clone(), l[DIG + 2 * w + 1].clone());
                let (cl, chi) = (l[DC + 2 * w].clone(), l[DC + 2 * w + 1].clone());
                builder.assert_zero(last.clone() * (hl + fin[w][0].clone() - ol.clone() - cl.clone() * k.clone()));
                builder.assert_zero(last.clone() * (hh + fin[w][1].clone() + cl - oh.clone() - chi * k.clone()));
                // big-endian bytes: hi = b0 b1, lo = b2 b3
                let by = |i: usize| db[4 * w + i].clone();
                builder.assert_eq(oh, by(0) * AB::Expr::from_u32(256) + by(1));
                builder.assert_eq(ol, by(2) * AB::Expr::from_u32(256) + by(3));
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
    pub h: [u32; 8],
    pub m: [u32; 16],
}

fn halves(w: u32) -> [u32; 2] {
    [w & 0xffff, w >> 16]
}

/// The compression function.
pub fn compress(h: [u32; 8], m: [u32; 16]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&m);
    for t in 16..64 {
        w[t] = s_1(w[t - 2]).wrapping_add(w[t - 7]).wrapping_add(s_0(w[t - 15])).wrapping_add(w[t - 16]);
    }
    let mut s = h;
    for t in 0..64 {
        s = round(s, K[t], w[t]);
    }
    core::array::from_fn(|i| h[i].wrapping_add(s[i]))
}

fn s_0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
fn s_1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// One round: the new state.
fn round(s: [u32; 8], k: u32, w: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = s;
    let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch = (e & f) ^ (!e & g);
    let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj = (a & b) ^ (a & c) ^ (b & c);
    let t1 = [h, big_s1, ch, k, w];
    let ne: Vec<u32> = t1.iter().copied().chain([d]).collect();
    let na: Vec<u32> = t1.iter().copied().chain([big_s0, maj]).collect();
    let fold = |v: &[u32]| v.iter().fold(0u32, |x, &y| x.wrapping_add(y));
    [fold(&na), a, b, c, fold(&ne), e, f, g]
}

/// Carries (lo, hi) of adding the words `terms` in halves.
fn carries(terms: &[u32]) -> (u32, u32) {
    let lo: u32 = terms.iter().map(|&t| t & 0xffff).sum();
    let c_lo = lo >> 16;
    let hi: u32 = terms.iter().map(|&t| t >> 16).sum::<u32>() + c_lo;
    (c_lo, hi >> 16)
}

/// The trace for `jobs` (padded with compressions of zeros to a power of two of rows, at least `min_rows`) and
/// each job's digest.
pub fn trace<F: Field>(jobs: &[Job], min_rows: usize, counts: &mut ByteCounts) -> (RowMajorMatrix<F>, Vec<[u32; 8]>) {
    let rows = (jobs.len().max(1) * ROUNDS).next_power_of_two().max(min_rows);
    let total = rows / ROUNDS;
    let mut v = F::zero_vec(rows * WIDTH);
    let mut digests = vec![];
    for (j, row_block) in v.chunks_mut(ROUNDS * WIDTH).enumerate().take(total) {
        let (job, active) = match jobs.get(j) {
            Some(job) => (*job, true),
            None => (Job { h: [0; 8], m: [0; 16] }, false),
        };
        let mut w = [0u32; 80];
        w[..16].copy_from_slice(&job.m);
        for t in 16..64 {
            w[t] = s_1(w[t - 2]).wrapping_add(w[t - 7]).wrapping_add(s_0(w[t - 15])).wrapping_add(w[t - 16]);
        }
        let mut s = job.h;
        let digest = compress(job.h, job.m);
        if active {
            digests.push(digest);
        }
        for (t, row) in row_block.chunks_mut(WIDTH).enumerate() {
            let put_bits = |row: &mut [F], at: usize, x: u32| (0..32).for_each(|i| row[at + i] = F::from_u32((x >> i) & 1));
            let put_halves = |row: &mut [F], at: usize, x: u32| {
                let h = halves(x);
                row[at] = F::from_u32(h[0]);
                row[at + 1] = F::from_u32(h[1]);
            };
            let put_n = |row: &mut [F], at: usize, x: u32, n: usize| (0..n).for_each(|i| row[at + i] = F::from_u32((x >> i) & 1));
            let [a, b, c, d, e, f, g, h] = s;
            put_bits(row, A, a);
            put_bits(row, A + 32, b);
            put_bits(row, A + 64, c);
            put_bits(row, E, e);
            put_bits(row, E + 32, f);
            put_bits(row, E + 64, g);
            put_halves(row, D, d);
            put_halves(row, H, h);
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t1 = [h, big_s1, ch, K[t], w[t]];
            let ne_terms: Vec<u32> = t1.iter().copied().chain([d]).collect();
            let na_terms: Vec<u32> = t1.iter().copied().chain([big_s0, maj]).collect();
            let ns = round(s, K[t], w[t]);
            put_bits(row, NA, ns[0]);
            put_bits(row, NE, ns[4]);
            let (cl, ch_) = carries(&na_terms);
            put_n(row, CA, cl, 3);
            put_n(row, CA + 3, ch_, 3);
            let (cl, ch_) = carries(&ne_terms);
            put_n(row, CE, cl, 3);
            put_n(row, CE + 3, ch_, 3);
            for i in 0..16 {
                put_halves(row, WIN + 2 * i, w[t + i]);
            }
            put_bits(row, WB1, w[t + 1]);
            put_bits(row, WB14, w[t + 14]);
            if t < 48 {
                let (cl, ch_) = carries(&[s_1(w[t + 14]), w[t + 9], s_0(w[t + 1]), w[t]]);
                put_n(row, CW, cl, 2);
                put_n(row, CW + 2, ch_, 2);
            }
            for i in 0..8 {
                put_halves(row, HIN + 2 * i, job.h[i]);
            }
            for i in 0..16 {
                put_halves(row, MSG + 2 * i, job.m[i]);
            }
            let mut db = [0u8; 32];
            if t == ROUNDS - 1 {
                for i in 0..8 {
                    put_halves(row, DIG + 2 * i, digest[i]);
                    let (cl, chi) = carries(&[job.h[i], ns[i]]);
                    row[DC + 2 * i] = F::from_u32(cl);
                    row[DC + 2 * i + 1] = F::from_u32(chi);
                    db[4 * i..4 * i + 4].copy_from_slice(&digest[i].to_be_bytes());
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

/// A job's message on the bus: (chaining value, block, digest) as halves.
pub fn message<F: Field>(job: &Job, digest: &[u32; 8]) -> Vec<F> {
    job.h.iter().chain(&job.m).chain(digest).flat_map(|&w| halves(w)).map(F::from_u32).collect()
}

/// Big-endian words of 64 bytes.
pub fn words(b: &[u8]) -> [u32; 16] {
    core::array::from_fn(|i| u32::from_be_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}
