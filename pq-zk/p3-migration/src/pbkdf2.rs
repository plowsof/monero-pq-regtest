//! PBKDF2-HMAC-SHA256 with a 32-byte password and a 32-byte salt, one 32-byte block, one row an iteration.
//!
//! The asker supplies the HMAC inner and outer states (the compressions of the key xor ipad and opad, which it
//! asks the SHA-256 table for). Row i asks the SHA-256 table for u_i = outer(inner(salt || INT(1))) on the first
//! row, outer(inner(u_i-1)) after, and xors u_i into the result byte by byte through the XOR table. The last row
//! (row `rounds`) sends (inner state, outer state, salt, result) on the bus.
//!
//! The table holds one derivation: its active rows are a prefix, counted from 1.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts, XorCounts, XOR_BUS};
use crate::sha256;

pub const BUS: &str = "pbkdf2";
pub const POLYSEED_ROUNDS: usize = 10000;

const IS: usize = 0; // inner state, 8 words as halves
const OS: usize = IS + 16; // outer state
const SALT: usize = OS + 16;
const UP: usize = SALT + 16; // u_i-1
const IN: usize = UP + 16; // the inner hash
const U: usize = IN + 16; // u_i
const UB: usize = U + 16; // u_i as bytes
const AP: usize = UB + 32; // the result so far
const AC: usize = AP + 32; // with u_i
const ACTIVE: usize = AC + 32;
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
const CTR: usize = LAST + 1;
pub const WIDTH: usize = CTR + 1;

#[derive(Clone, Copy, Debug)]
pub struct Pbkdf2 {
    pub rounds: usize,
}

impl<F> BaseAir<F> for Pbkdf2 {
    fn width(&self) -> usize {
        WIDTH
    }
}

fn halves<E: PrimeCharacteristicRing>(w: u32) -> [E; 2] {
    [E::from_u32(w & 0xffff), E::from_u32(w >> 16)]
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Pbkdf2 {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let n: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let r = |c: usize, k: usize| l[c..c + k].to_vec();
        let one = AB::Expr::ONE;
        let (active, first, last) = (l[ACTIVE].clone(), l[FIRST].clone(), l[LAST].clone());
        for b in [&active, &first, &last] {
            builder.assert_bool(b.clone());
        }

        // the active rows are a prefix; the first starts the count and the result
        builder.when_first_row().assert_eq(first.clone(), active.clone());
        builder.when_first_row().assert_one(l[CTR].clone());
        for i in 0..32 {
            builder.when_first_row().assert_zero(l[AP + i].clone());
        }
        builder.when_transition().assert_zero(n[FIRST].clone());
        builder.when_transition().assert_zero(n[ACTIVE].clone() * (one.clone() - active.clone()));
        builder.when_transition().assert_eq(last.clone(), active.clone() - n[ACTIVE].clone());
        builder.when_last_row().assert_eq(last.clone(), active.clone());
        builder.when_transition().assert_eq(n[CTR].clone(), l[CTR].clone() + one.clone());
        builder.assert_zero(last.clone() * (l[CTR].clone() - AB::Expr::from_usize(self.rounds)));
        // states and salt stay; u and the result carry to the next iteration
        let na = n[ACTIVE].clone();
        for i in 0..48 {
            builder.when_transition().assert_zero(na.clone() * (n[IS + i].clone() - l[IS + i].clone()));
        }
        for i in 0..16 {
            builder.when_transition().assert_zero(na.clone() * (n[UP + i].clone() - l[U + i].clone()));
        }
        for i in 0..32 {
            builder.when_transition().assert_zero(na.clone() * (n[AP + i].clone() - l[AC + i].clone()));
        }

        // u_i as big-endian bytes, xored into the result
        let ub = r(UB, 32);
        for w in 0..8 {
            let k = AB::Expr::from_u32(256);
            builder.assert_eq(l[U + 2 * w + 1].clone(), ub[4 * w].clone() * k.clone() + ub[4 * w + 1].clone());
            builder.assert_eq(l[U + 2 * w].clone(), ub[4 * w + 2].clone() * k + ub[4 * w + 3].clone());
        }
        bytes::send(builder, &ub);
        for i in 0..32 {
            builder.push_interaction(XOR_BUS, [l[AP + i].clone(), ub[i].clone(), l[AC + i].clone()], Count::bounded(active.clone(), 1));
        }

        // the inner block: salt || INT(1) on the first row, else u_i-1; then the padding for 64 + 36 or 64 + 32 bytes
        let nf = one.clone() - first.clone();
        let mut block: Vec<AB::Expr> = (0..16).map(|i| first.clone() * l[SALT + i].clone() + nf.clone() * l[UP + i].clone()).collect();
        let pick = |a: u32, b: u32| -> [AB::Expr; 2] {
            let (x, y) = (halves::<AB::Expr>(a), halves::<AB::Expr>(b));
            [first.clone() * x[0].clone() + nf.clone() * y[0].clone(), first.clone() * x[1].clone() + nf.clone() * y[1].clone()]
        };
        block.extend(pick(1, 0x8000_0000));
        block.extend(pick(0x8000_0000, 0));
        for _ in 10..15 {
            block.extend(halves::<AB::Expr>(0));
        }
        block.extend(pick(800, 768));
        let ask = Count::bounded(-active.clone(), 1);
        let inner: Vec<AB::Expr> = [r(IS, 16), block, r(IN, 16)].concat();
        builder.push_interaction(sha256::BUS, inner, ask.clone());
        let mut oblock = r(IN, 16);
        oblock.extend(halves::<AB::Expr>(0x8000_0000));
        for _ in 9..15 {
            oblock.extend(halves::<AB::Expr>(0));
        }
        oblock.extend(halves::<AB::Expr>(768));
        let outer: Vec<AB::Expr> = [r(OS, 16), oblock, r(U, 16)].concat();
        builder.push_interaction(sha256::BUS, outer, ask);

        let out: Vec<AB::Expr> = [r(IS, 48), r(AC, 32)].concat();
        builder.push_interaction(BUS, out, Count::bounded(last, 1));
    }
}

/// One derivation: the password and salt (32 bytes each).
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub password: [u8; 32],
    pub salt: [u8; 32],
}

/// The HMAC key blocks (key xor ipad, key xor opad) of a 32-byte password.
pub fn key_blocks(password: &[u8; 32]) -> ([u8; 64], [u8; 64]) {
    let (mut i, mut o) = ([0x36u8; 64], [0x5cu8; 64]);
    for k in 0..32 {
        i[k] ^= password[k];
        o[k] ^= password[k];
    }
    (i, o)
}

/// (inner state, outer state) of a 32-byte password.
pub fn states(password: &[u8; 32]) -> ([u32; 8], [u32; 8]) {
    let (i, o) = key_blocks(password);
    (sha256::compress(sha256::IV, sha256::words(&i)), sha256::compress(sha256::IV, sha256::words(&o)))
}

fn pad32(d: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(d);
    m[8] = 0x8000_0000;
    m[15] = 768;
    m
}

/// The trace (at least `min_rows` rows), the compressions it asks for, and the result.
pub fn trace<F: Field>(table: &Pbkdf2, job: Option<&Job>, min_rows: usize, counts: &mut ByteCounts, xors: &mut XorCounts) -> (RowMajorMatrix<F>, Vec<sha256::Job>, [u8; 32]) {
    let rows = table.rounds.next_power_of_two().max(min_rows);
    let mut v = F::zero_vec(rows * WIDTH);
    let mut sha = vec![];
    let mut acc = [0u8; 32];
    let Some(job) = job else {
        for (r, row) in v.chunks_mut(WIDTH).enumerate() {
            row[CTR] = F::from_usize(r + 1);
            counts.add(&[0u8; 32]);
        }
        return (RowMajorMatrix::new(v, WIDTH), sha, acc);
    };
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let mut up = [0u32; 8];
    for (r, row) in v.chunks_mut(WIDTH).enumerate() {
        let active = r < table.rounds;
        row[CTR] = F::from_usize(r + 1);
        let put = |row: &mut [F], at: usize, ws: &[u32]| {
            for (i, &w) in ws.iter().enumerate() {
                row[at + 2 * i] = F::from_u32(w & 0xffff);
                row[at + 2 * i + 1] = F::from_u32(w >> 16);
            }
        };
        if !active {
            counts.add(&[0u8; 32]);
            continue;
        }
        row[ACTIVE] = F::ONE;
        row[FIRST] = F::from_bool(r == 0);
        row[LAST] = F::from_bool(r + 1 == table.rounds);
        put(row, IS, &is);
        put(row, OS, &os);
        put(row, SALT, &salt[..8]);
        put(row, UP, &up);
        let m = if r == 0 {
            let mut m = [0u32; 16];
            m[..8].copy_from_slice(&salt[..8]);
            m[8] = 1;
            m[9] = 0x8000_0000;
            m[15] = 800;
            m
        } else {
            pad32(&up)
        };
        let inner = sha256::compress(is, m);
        sha.push(sha256::Job { h: is, m });
        let om = pad32(&inner);
        let u = sha256::compress(os, om);
        sha.push(sha256::Job { h: os, m: om });
        put(row, IN, &inner);
        put(row, U, &u);
        let ub: Vec<u8> = u.iter().flat_map(|w| w.to_be_bytes()).collect();
        for i in 0..32 {
            row[UB + i] = F::from_u8(ub[i]);
            row[AP + i] = F::from_u8(acc[i]);
            xors.add(acc[i], ub[i]);
            acc[i] ^= ub[i];
            row[AC + i] = F::from_u8(acc[i]);
        }
        counts.add(&ub);
        up = u;
    }
    (RowMajorMatrix::new(v, WIDTH), sha, acc)
}

/// A job's message on the bus.
pub fn message<F: Field>(job: &Job, out: &[u8; 32]) -> Vec<F> {
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let mut v: Vec<F> = is.iter().chain(&os).chain(&salt[..8]).flat_map(|&w| [w & 0xffff, w >> 16]).map(F::from_u32).collect();
    v.extend(out.iter().map(|&b| F::from_u8(b)));
    v
}
