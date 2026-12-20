//! PBKDF2-HMAC-SHA256 with a 32-byte password and a 32-byte salt, one 32-byte block, one row an iteration.
//!
//! The asker supplies the HMAC inner and outer states (the compressions of the key xor ipad and opad, which it
//! asks the SHA-256 table for). Row i asks the SHA-256 table for u_i = outer(inner(salt || INT(1))) on the first
//! row, outer(inner(u_i-1)) after, and xors u_i into the result byte by byte through the XOR table. The last row
//! (row `rounds`) sends (inner state, outer state, salt, result) on the bus.
//!
//! The table holds one derivation, or one segment of it: rounds `from` to `to` of `rounds`. A segment that does not
//! start at round 1 opens a commitment to the state the segment before it left (inner and outer states, salt, u and
//! the result so far, with 32 random bytes); one that does not end at the last round makes such a commitment in
//! place of sending on the bus. The commitments are BLAKE2s digests the proof makes public, so a long derivation can
//! be proved in pieces that each fit in a small machine, and nothing about the password shows between them.
//!
//! The active rows are a prefix, counted from `from`.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts, XorCounts, XOR_BUS};
use crate::{blake, sha256};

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
// a commitment's 32 random bytes as halves, then its four inner digests
const R: usize = CTR + 1;
const H1: usize = R + 16;
const H2: usize = H1 + 16;
const H3: usize = H2 + 16;
const H4: usize = H3 + 16;
pub const WIDTH: usize = H4 + 16;

/// The BLAKE2s tag of the commitments between segments; c0 tells their five hashes apart.
pub const TAG_CHAIN: u32 = 7;

#[derive(Clone, Copy, Debug)]
pub struct Pbkdf2 {
    /// rounds of the whole derivation
    pub rounds: usize,
    /// the first and the last round this table proves, counted from 1
    pub from: usize,
    pub to: usize,
    /// the commitment opened on the first row (when `from` > 1) and the one made on the last (when `to` < `rounds`)
    pub c_in: [u32; 8],
    pub c_out: [u32; 8],
}

impl Pbkdf2 {
    /// The whole derivation in one table.
    pub fn whole(rounds: usize) -> Self {
        Self { rounds, from: 1, to: rounds, c_in: [0; 8], c_out: [0; 8] }
    }
    pub fn opens(&self) -> bool {
        self.from > 1
    }
    pub fn closes(&self) -> bool {
        self.to < self.rounds
    }
    pub fn active_rows(&self) -> usize {
        self.to + 1 - self.from
    }
    /// The commitments as public values: the opened one, then the made one.
    pub fn public(&self) -> Vec<u32> {
        let mut v = vec![];
        if self.opens() {
            v.extend(self.c_in.iter().flat_map(|&w| [w & 0xffff, w >> 16]));
        }
        if self.closes() {
            v.extend(self.c_out.iter().flat_map(|&w| [w & 0xffff, w >> 16]));
        }
        v
    }
}

impl<F> BaseAir<F> for Pbkdf2 {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        self.public().len()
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
        builder.when_first_row().assert_eq(l[CTR].clone(), AB::Expr::from_usize(self.from));
        if !self.opens() {
            for i in 0..32 {
                builder.when_first_row().assert_zero(l[AP + i].clone());
            }
        }
        builder.when_transition().assert_zero(n[FIRST].clone());
        builder.when_transition().assert_zero(n[ACTIVE].clone() * (one.clone() - active.clone()));
        builder.when_transition().assert_eq(last.clone(), active.clone() - n[ACTIVE].clone());
        builder.when_last_row().assert_eq(last.clone(), active.clone());
        builder.when_transition().assert_eq(n[CTR].clone(), l[CTR].clone() + one.clone());
        builder.assert_zero(last.clone() * (l[CTR].clone() - AB::Expr::from_usize(self.to)));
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
        // a segment that opens a commitment starts from u_from-1, like any later row
        let first = if self.opens() { AB::Expr::ZERO } else { first };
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

        if self.closes() {
            commit(builder, &l, U, AC, &self.c_out, last);
        } else {
            let out: Vec<AB::Expr> = [r(IS, 48), r(AC, 32)].concat();
            builder.push_interaction(BUS, out, Count::bounded(last, 1));
        }
        if self.opens() {
            commit(builder, &l, UP, AP, &self.c_in, l[FIRST].clone());
        }
    }
}

/// The commitment to (inner state, outer state, salt, u at `u`, result at `acc`, R) on the row where `when` is 1,
/// equal to `c`: five hashes asked of the BLAKE2s table.
fn commit<AB: AirBuilder + InteractionBuilder>(builder: &mut AB, l: &[AB::Expr], u: usize, acc: usize, c: &[u32; 8], when: AB::Expr) {
    let r = |c: usize, k: usize| l[c..c + k].to_vec();
    let k = AB::Expr::from_u32(256);
    let acc_halves: Vec<AB::Expr> = (0..16).map(|h| l[acc + 2 * h].clone() + l[acc + 2 * h + 1].clone() * k.clone()).collect();
    let digest: Vec<AB::Expr> = c.iter().flat_map(|&w| halves::<AB::Expr>(w)).collect();
    let ask = |builder: &mut AB, i: u32, a: Vec<AB::Expr>, b: Vec<AB::Expr>, d: Vec<AB::Expr>| {
        let mut msg: Vec<AB::Expr> = [TAG_CHAIN, i, 0, 0].iter().flat_map(|&w| halves::<AB::Expr>(w)).collect();
        msg.extend(a);
        msg.extend(b);
        msg.extend(d);
        builder.push_interaction(blake::BUS, msg, Count::bounded(-when.clone(), 1));
    };
    ask(builder, 1, r(IS, 16), r(OS, 16), r(H1, 16));
    ask(builder, 2, r(u, 16), acc_halves, r(H2, 16));
    ask(builder, 3, r(SALT, 16), r(R, 16), r(H3, 16));
    ask(builder, 4, r(H1, 16), r(H2, 16), r(H4, 16));
    ask(builder, 5, r(H4, 16), r(H3, 16), digest);
}

/// The hidden state between two segments: after round `round`, u of that round and the result so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub round: usize,
    pub u: [u32; 8],
    pub acc: [u8; 32],
}

/// The five BLAKE2s jobs of the commitment to `state` of `job` with randomness `r`, and the commitment.
pub fn commitment_jobs(job: &Job, state: &State, r: &[u8; 32]) -> (Vec<blake::Job>, [u32; 8]) {
    use pq_relation::blake2s::hash;
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let salt8: [u32; 8] = core::array::from_fn(|i| salt[i]);
    let le = |b: &[u8; 32]| -> [u32; 8] { core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())) };
    let (accw, rw) = (le(&state.acc), le(r));
    let j = |i: u32, a: [u32; 8], b: [u32; 8]| blake::Job { tag: TAG_CHAIN, c: [i, 0, 0], a, b };
    let h1 = hash(TAG_CHAIN, &is, &os, [1, 0, 0]);
    let h2 = hash(TAG_CHAIN, &state.u, &accw, [2, 0, 0]);
    let h3 = hash(TAG_CHAIN, &salt8, &rw, [3, 0, 0]);
    let h4 = hash(TAG_CHAIN, &h1, &h2, [4, 0, 0]);
    let c = hash(TAG_CHAIN, &h4, &h3, [5, 0, 0]);
    (vec![j(1, is, os), j(2, state.u, accw), j(3, salt8, rw), j(4, h1, h2), j(5, h4, h3)], c)
}

/// The state after `rounds` rounds of `job`, from round 1.
pub fn state_after(job: &Job, rounds: usize) -> State {
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let mut acc = [0u8; 32];
    let mut up = [0u32; 8];
    for r in 0..rounds {
        let m = if r == 0 { first_block(&salt) } else { pad32(&up) };
        let inner = sha256::compress(is, m);
        let u = sha256::compress(os, pad32(&inner));
        for (i, b) in u.iter().flat_map(|w| w.to_be_bytes()).enumerate() {
            acc[i] ^= b;
        }
        up = u;
    }
    State { round: rounds, u: up, acc }
}

fn first_block(salt: &[u32; 16]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(&salt[..8]);
    m[8] = 1;
    m[9] = 0x8000_0000;
    m[15] = 800;
    m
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

/// The randomness of the commitments a segment opens and makes, and the state it starts from.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ends {
    /// the state before `from` and the randomness of its commitment (when `from` > 1)
    pub start: Option<(State, [u8; 32])>,
    /// the randomness of the commitment made after `to` (when `to` < `rounds`)
    pub r_out: Option<[u8; 32]>,
}

/// What a trace asks of other tables and leaves.
pub struct Made<F> {
    pub trace: RowMajorMatrix<F>,
    pub sha: Vec<sha256::Job>,
    pub blake: Vec<blake::Job>,
    /// the state after `to`
    pub end: State,
}

/// The trace (at least `min_rows` rows) of `table` for `job`, which must be given the ends it opens and makes.
pub fn trace<F: Field>(table: &Pbkdf2, job: Option<&Job>, ends: &Ends, min_rows: usize, counts: &mut ByteCounts, xors: &mut XorCounts) -> Result<Made<F>, String> {
    let rows = table.active_rows().next_power_of_two().max(min_rows);
    let mut v = F::zero_vec(rows * WIDTH);
    let mut sha = vec![];
    let mut blake_jobs = vec![];
    let Some(job) = job else {
        for (r, row) in v.chunks_mut(WIDTH).enumerate() {
            row[CTR] = F::from_usize(table.from + r);
            counts.add(&[0u8; 32]);
        }
        return Ok(Made { trace: RowMajorMatrix::new(v, WIDTH), sha, blake: blake_jobs, end: State { round: 0, u: [0; 8], acc: [0; 32] } });
    };
    if table.opens() && table.closes() && table.active_rows() < 2 {
        return Err("a segment that opens and makes a commitment needs two rounds".into());
    }
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let (mut up, mut acc) = ([0u32; 8], [0u8; 32]);
    let mut r_in = [0u8; 32];
    if table.opens() {
        let (st, r) = ends.start.ok_or("the segment's start state is missing")?;
        if st.round + 1 != table.from {
            return Err("the start state is not of the round before the segment".into());
        }
        let (jobs, c) = commitment_jobs(job, &st, &r);
        if c != table.c_in {
            return Err("the start state does not open the commitment".into());
        }
        blake_jobs.extend(jobs);
        (up, acc, r_in) = (st.u, st.acc, r);
    }
    let put = |row: &mut [F], at: usize, ws: &[u32]| {
        for (i, &w) in ws.iter().enumerate() {
            row[at + 2 * i] = F::from_u32(w & 0xffff);
            row[at + 2 * i + 1] = F::from_u32(w >> 16);
        }
    };
    let le = |b: &[u8; 32]| -> [u32; 8] { core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())) };
    // the inner digests of a commitment, as the AIR asks for them
    let digests = |st: &State, r: &[u8; 32]| -> [[u32; 8]; 4] {
        let (j, _) = commitment_jobs(job, st, r);
        let h = |x: &blake::Job| pq_relation::blake2s::hash(x.tag, &x.a, &x.b, x.c);
        [h(&j[0]), h(&j[1]), h(&j[2]), h(&j[3])]
    };
    let n = table.active_rows();
    for (r, row) in v.chunks_mut(WIDTH).enumerate() {
        row[CTR] = F::from_usize(table.from + r);
        if r >= n {
            counts.add(&[0u8; 32]);
            continue;
        }
        row[ACTIVE] = F::ONE;
        row[FIRST] = F::from_bool(r == 0);
        row[LAST] = F::from_bool(r + 1 == n);
        put(row, IS, &is);
        put(row, OS, &os);
        put(row, SALT, &salt[..8]);
        put(row, UP, &up);
        if r == 0 && table.opens() {
            put(row, R, &le(&r_in));
            let st = State { round: table.from - 1, u: up, acc };
            for (k, d) in digests(&st, &r_in).iter().enumerate() {
                put(row, H1 + 16 * k, d);
            }
        }
        let m = if table.from + r == 1 { first_block(&salt) } else { pad32(&up) };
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
        if r + 1 == n && table.closes() {
            let r_out = ends.r_out.ok_or("the randomness of the segment's commitment is missing")?;
            let st = State { round: table.to, u, acc };
            let (jobs, c) = commitment_jobs(job, &st, &r_out);
            if c != table.c_out {
                return Err("the end state does not give the segment's commitment".into());
            }
            blake_jobs.extend(jobs);
            put(row, R, &le(&r_out));
            for (k, d) in digests(&st, &r_out).iter().enumerate() {
                put(row, H1 + 16 * k, d);
            }
        }
    }
    Ok(Made { trace: RowMajorMatrix::new(v, WIDTH), sha, blake: blake_jobs, end: State { round: table.to, u: up, acc } })
}

/// A job's message on the bus.
pub fn message<F: Field>(job: &Job, out: &[u8; 32]) -> Vec<F> {
    let (is, os) = states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let mut v: Vec<F> = is.iter().chain(&os).chain(&salt[..8]).flat_map(|&w| [w & 0xffff, w >> 16]).map(F::from_u32).collect();
    v.extend(out.iter().map(|&b| F::from_u8(b)));
    v
}
