//! Scalar multiplication s B for a fixed base B (G or H), in a block of 64 rows, one 4-bit window a row from the
//! bottom: row i adds d 16^i B, with d the window's digit. No doubling, so 7 products a row (asked of the field
//! multiplication table) where the general table takes 15 and 4 times the rows.
//!
//! The 2 x 16 multiples of each window are fixed (periodic) columns, which the verifier computes itself. A row's
//! digit and base are one flag of 32 (base, digit); the row copies the chosen multiple into its base columns. Two rows
//! make a byte of the scalar: digit_i + 16 digit_(i+1) = byte i/2 on even rows. The last row of an active block sends
//! (s, B, s B) on the "smul" bus, as the general table does.

use std::borrow::Cow;
use std::sync::OnceLock;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::ByteCounts;
use crate::ed::{self, Base, Eval, Point, Witness};
use crate::field25519::{modulus, LIMBS};
use crate::{fieldmul, smul};

pub const BLOCK: usize = 64;
const BASES: usize = 2;
const DIGITS: usize = 16;
const FLAGS: usize = BASES * DIGITS;

const ACC: usize = 0;
const SCALAR: usize = ACC + 4 * LIMBS;
/// flag b * 16 + d: base b, digit d
const FLAG: usize = SCALAR + LIMBS;
const ACTIVE: usize = FLAG + FLAGS;
/// Copies of the block's first and last row flags: bus counts cannot read periodic columns.
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
/// the chosen multiple, affine (x, y, 2 d x y)
const BASE: usize = LAST + 1;
const OPS: usize = BASE + 3 * LIMBS;
/// Products a row asks for: one addition.
const PRODUCTS: usize = 7;
pub const WIDTH: usize = OPS + PRODUCTS * LIMBS;

// periodic columns
const BLOCK_FIRST: usize = 0;
const BLOCK_LAST: usize = 1;
const EVEN: usize = 2;
/// 1 on row 2 j: byte j of the scalar
const SELECT: usize = 3;
/// multiple (b, d) of window i, limb l, at MULTIPLES + (b * 16 + d) * 96 + l
const MULTIPLES: usize = SELECT + LIMBS;

/// The fixed bases' affine points: G, then H.
fn bases() -> [(BigUint, BigUint); BASES] {
    [ed::generator(), ed::decompress(&crate::migration::H_BYTES).expect("H is a point")]
}

/// (x1, y1) + (x2, y2) on the curve -x^2 + y^2 = 1 + d x^2 y^2 (complete).
fn add_affine(a: &(BigUint, BigUint), b: &(BigUint, BigUint)) -> (BigUint, BigUint) {
    let p = modulus();
    let t = ed::d() * &a.0 * &b.0 % &p * &a.1 % &p * &b.1 % &p;
    let one = BigUint::from(1u8);
    let x = (&a.0 * &b.1 + &a.1 * &b.0) % &p * ed::inv(&((&one + &t) % &p)) % &p;
    let y = (&a.1 * &b.1 + &a.0 * &b.0) % &p * ed::inv(&((&one + &p - &t) % &p)) % &p;
    (x, y)
}

/// multiples()[b][i][d]: d 16^i B_b as a base (x, y, 2 d x y).
fn multiples() -> &'static Vec<Vec<Vec<Base<i64>>>> {
    static M: OnceLock<Vec<Vec<Vec<Base<i64>>>>> = OnceLock::new();
    M.get_or_init(|| {
        bases()
            .iter()
            .map(|b| {
                let mut q = b.clone();
                (0..BLOCK)
                    .map(|_| {
                        let mut row = vec![];
                        let mut m = (BigUint::from(0u8), BigUint::from(1u8));
                        for _ in 0..DIGITS {
                            row.push(ed::base(&m.0, &m.1));
                            m = add_affine(&m, &q);
                        }
                        // m is now 16 q
                        q = m;
                        row
                    })
                    .collect()
            })
            .collect()
    })
}

/// The fixed base a job uses, if it is one.
pub fn base_index(job: &smul::Job) -> Option<usize> {
    bases().iter().position(|(x, y)| *x == job.x && *y == job.y)
}

#[derive(Clone, Debug)]
pub struct FixedMul<F> {
    periodic: Vec<Vec<F>>,
}

impl<F: Field> Default for FixedMul<F> {
    fn default() -> Self {
        let col = |f: &dyn Fn(usize) -> i64| (0..BLOCK).map(|r| F::from_i64(f(r))).collect::<Vec<F>>();
        let mut periodic = vec![col(&|r| (r == 0) as i64), col(&|r| (r == BLOCK - 1) as i64), col(&|r| (r % 2 == 0) as i64)];
        for j in 0..LIMBS {
            periodic.push(col(&|r| (r == 2 * j) as i64));
        }
        let m = multiples();
        for b in 0..BASES {
            for d in 0..DIGITS {
                for l in 0..3 * LIMBS {
                    periodic.push(col(&|r| {
                        let v = &m[b][r][d];
                        [&v.x, &v.y, &v.kt][l / LIMBS][l % LIMBS]
                    }));
                }
            }
        }
        Self { periodic }
    }
}

impl<F: Field> BaseAir<F> for FixedMul<F> {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    /// the next row's point, scalar, flags and activity
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..FIRST).collect()
    }
}

fn point<T: Clone>(v: &[T]) -> Point<T> {
    Point { x: v[..LIMBS].to_vec(), y: v[LIMBS..2 * LIMBS].to_vec(), z: v[2 * LIMBS..3 * LIMBS].to_vec(), t: v[3 * LIMBS..4 * LIMBS].to_vec() }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for FixedMul<AB::F>
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let x = |i: usize| -> AB::Expr { local[i].into() };
        let k = |v: i64| AB::Expr::from_i64(v);

        // one flag of 32: the digit and the base
        let mut sum = k(0);
        for f in 0..FLAGS {
            builder.assert_bool(x(FLAG + f));
            sum += x(FLAG + f);
        }
        builder.assert_one(sum);
        let digit = |row: &[AB::Var]| (0..FLAGS).fold(k(0), |acc, f| acc + row[FLAG + f].into() * k((f % DIGITS) as i64));
        let is_h = (DIGITS..FLAGS).fold(k(0), |acc, f| acc + x(FLAG + f));
        builder.assert_bool(x(ACTIVE));

        // the chosen multiple
        for l in 0..3 * LIMBS {
            let chosen = (0..FLAGS).fold(k(0), |acc, f| acc + x(FLAG + f) * per[MULTIPLES + f * 3 * LIMBS + l].clone());
            builder.assert_eq(x(BASE + l), chosen);
        }

        let acc = point(&local[ACC..SCALAR].iter().map(|&v| v.into()).collect::<Vec<AB::Expr>>());
        let b = {
            let v: Vec<AB::Expr> = local[BASE..OPS].iter().map(|&v| v.into()).collect();
            Base { x: v[..LIMBS].to_vec(), y: v[LIMBS..2 * LIMBS].to_vec(), kt: v[2 * LIMBS..].to_vec() }
        };
        let out = {
            let mut o = Eval { builder: &mut *builder, cols: &local[OPS..], pos: 0, mul_gate: Some(x(ACTIVE)) };
            let out = ed::add(&mut o, &acc, &b);
            debug_assert_eq!(o.pos, WIDTH - OPS);
            out
        };

        // a block starts from the identity
        let id = ed::identity();
        let first = per[BLOCK_FIRST].clone();
        for (v, c) in [(&acc.x, &id.x), (&acc.y, &id.y), (&acc.z, &id.z), (&acc.t, &id.t)] {
            for i in 0..LIMBS {
                builder.assert_zero(first.clone() * (v[i].clone() - k(c[i])));
            }
        }
        // within a block the point carries over and the scalar, base and flag stay the same
        let carried: Vec<AB::Expr> = [out.x.clone(), out.y.clone(), out.z.clone(), out.t.clone()].concat();
        let next_is_h = (DIGITS..FLAGS).fold(k(0), |acc, f| acc + next[FLAG + f].into());
        {
            let inside = AB::Expr::ONE - per[BLOCK_LAST].clone();
            let mut t = builder.when_transition();
            let mut t = t.when(inside);
            for i in 0..4 * LIMBS {
                t.assert_eq(next[ACC + i], carried[i].clone());
            }
            for i in SCALAR..FLAG {
                t.assert_eq(next[i], local[i]);
            }
            t.assert_eq(next_is_h, is_h.clone());
            t.assert_eq(next[ACTIVE], local[ACTIVE]);
        }
        // digits to bytes: on row 2 j, digit + 16 next digit = byte j
        let byte = (0..LIMBS).fold(k(0), |acc, j| acc + per[SELECT + j].clone() * x(SCALAR + j));
        builder.when_transition().assert_eq(per[EVEN].clone() * (digit(&local) + digit(&next) * k(16)), byte);

        builder.assert_eq(x(FIRST), first);
        builder.assert_eq(x(LAST), per[BLOCK_LAST].clone());

        // (s, B, s B), B the base the flags pick
        let consts: Vec<Vec<i64>> = bases().iter().map(|(bx, by)| { let b = ed::base(bx, by); [b.x, b.y, b.kt].concat() }).collect();
        let mut msg: Vec<AB::Expr> = (SCALAR..FLAG).map(x).collect();
        msg.extend((0..3 * LIMBS).map(|l| k(consts[0][l]) + is_h.clone() * k(consts[1][l] - consts[0][l])));
        msg.extend(carried);
        builder.push_interaction(smul::BUS, msg, Count::bounded(x(LAST) * x(ACTIVE), 1));
    }
}

/// The trace for `jobs` (each on a fixed base; padded with inactive ones to at least `min_rows` rows, a power of two),
/// and each active job's result in extended coordinates, as the bus carries it. Active jobs' products go to `muls`.
pub fn trace<F: Field>(jobs: &[smul::Job], min_rows: usize, muls: &mut Vec<fieldmul::Job>) -> (RowMajorMatrix<F>, Vec<Point<i64>>) {
    let mut jobs = jobs.to_vec();
    let (gx, gy) = ed::generator();
    while jobs.len() * BLOCK < min_rows || !jobs.len().is_power_of_two() {
        jobs.push(smul::Job { scalar: [0; 32], x: gx.clone(), y: gy.clone(), active: false });
    }
    let m = multiples();
    let mut counts = ByteCounts::default();
    let mut values = F::zero_vec(jobs.len() * BLOCK * WIDTH);
    let mut results = vec![];
    for (job, block) in jobs.iter().zip(values.chunks_mut(BLOCK * WIDTH)) {
        let bi = base_index(job).expect("a fixed base");
        let mut p = ed::identity();
        for (r, row) in block.chunks_mut(WIDTH).enumerate() {
            let d = ((job.scalar[r / 2] >> (4 * (r % 2))) & 15) as usize;
            let set = |row: &mut [F], at: usize, v: &[i64]| v.iter().enumerate().for_each(|(i, l)| row[at + i] = F::from_i64(*l));
            set(row, ACC, &[p.x.clone(), p.y.clone(), p.z.clone(), p.t.clone()].concat());
            set(row, SCALAR, &job.scalar.map(|v| v as i64));
            row[FLAG + bi * DIGITS + d] = F::ONE;
            row[ACTIVE] = F::from_bool(job.active);
            row[FIRST] = F::from_bool(r == 0);
            row[LAST] = F::from_bool(r == BLOCK - 1);
            let b = &m[bi][r][d];
            set(row, BASE, &[b.x.clone(), b.y.clone(), b.kt.clone()].concat());
            let mut unasked = vec![];
            let asked = if job.active { &mut *muls } else { &mut unasked };
            let mut o = Witness { row: &mut row[OPS..], pos: 0, counts: &mut counts, muls: Some(asked) };
            p = ed::add(&mut o, &p, b);
        }
        if job.active {
            results.push(p.clone());
        }
    }
    (RowMajorMatrix::new(values, WIDTH), results)
}
