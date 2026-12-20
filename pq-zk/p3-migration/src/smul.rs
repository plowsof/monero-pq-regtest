//! Scalar multiplication: s B for a 256-bit scalar s and an affine point B, in a block of 256 rows, one bit a row
//! from the top: each row doubles the running point and, if its bit is 1, adds B. The last row of an active block
//! sends (s, B, s B) on the "smul" bus; s B in extended coordinates, which the receiver normalises.
//!
//! The bits are tied to the scalar's bytes: within each group of 8 rows, acc = 2 acc + bit, and on the eighth row
//! acc equals the byte the row's position picks. Fixed (periodic) columns mark where blocks and bytes start and end.
//!
//! An active block asks the field multiplication table for its products; a row holds only their results.

use std::borrow::Cow;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts};
use crate::ed::{self, Base, Eval, Fe, Ops, Point, Witness};
use crate::fieldmul;
use crate::field25519::LIMBS;

pub const BUS: &str = "smul";
pub const BLOCK: usize = 256;

const P_IN: usize = 0;
const BASE: usize = P_IN + 4 * LIMBS;
const SCALAR: usize = BASE + 3 * LIMBS;
const BIT: usize = SCALAR + LIMBS;
const ACC: usize = BIT + 1;
const ACTIVE: usize = ACC + 1;
/// Copies of the block's first and last row flags: bus counts cannot read periodic columns.
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
const OPS: usize = LAST + 1;
/// Products a row asks for: 8 to double, 7 to add.
const PRODUCTS: usize = 15;
pub const WIDTH: usize = OPS + PRODUCTS * LIMBS + 4 * LIMBS;

// periodic columns
const BLOCK_FIRST: usize = 0;
const BLOCK_LAST: usize = 1;
const BYTE_FIRST: usize = 2;
const BYTE_LAST: usize = 3;
const SELECT: usize = 4;

#[derive(Clone, Debug)]
pub struct ScalarMul<F> {
    periodic: Vec<Vec<F>>,
}

impl<F: Field> Default for ScalarMul<F> {
    fn default() -> Self {
        let col = |f: &dyn Fn(usize) -> bool| (0..BLOCK).map(|r| F::from_bool(f(r))).collect::<Vec<F>>();
        let mut periodic = vec![col(&|r| r == 0), col(&|r| r == BLOCK - 1), col(&|r| r % 8 == 0), col(&|r| r % 8 == 7)];
        // byte j of the scalar is consumed on rows 8 (31 - j) .. 8 (31 - j) + 7
        for j in 0..LIMBS {
            periodic.push(col(&|r| r / 8 == 31 - j));
        }
        Self { periodic }
    }
}

impl<F: Field> BaseAir<F> for ScalarMul<F> {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    /// the next row's point, base, scalar, bit, accumulator and flag
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..FIRST).collect()
    }
}

fn point<T: Clone>(v: &[T]) -> Point<T> {
    Point { x: v[..LIMBS].to_vec(), y: v[LIMBS..2 * LIMBS].to_vec(), z: v[2 * LIMBS..3 * LIMBS].to_vec(), t: v[3 * LIMBS..4 * LIMBS].to_vec() }
}

fn base<T: Clone>(v: &[T]) -> Base<T> {
    Base { x: v[..LIMBS].to_vec(), y: v[LIMBS..2 * LIMBS].to_vec(), kt: v[2 * LIMBS..3 * LIMBS].to_vec() }
}

/// One row: double, add, and keep the sum if the bit is 1.
fn step<O: Ops>(o: &mut O, bit: &O::T, p: &Point<O::T>, b: &Base<O::T>) -> Point<O::T> {
    let d = ed::double(o, p);
    let s = ed::add(o, &d, b);
    Point { x: o.select(bit, &s.x, &d.x), y: o.select(bit, &s.y, &d.y), z: o.select(bit, &s.z, &d.z), t: o.select(bit, &s.t, &d.t) }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for ScalarMul<AB::F>
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let e = |v: &[AB::Var]| -> Vec<AB::Expr> { v.iter().map(|&x| x.into()).collect() };

        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());
        builder.assert_bool(local[ACTIVE]);
        let p_in = point(&e(&local[P_IN..BASE]));
        let b = base(&e(&local[BASE..SCALAR]));

        let out = {
            let mut o = Eval { builder: &mut *builder, cols: &local[OPS..], pos: 0, mul_gate: Some(local[ACTIVE].into()) };
            let out = step(&mut o, &bit, &p_in, &b);
            debug_assert_eq!(o.pos, WIDTH - OPS);
            out
        };

        // a block starts from the identity
        let id = ed::identity();
        let first = per[BLOCK_FIRST].clone();
        for (v, c) in [(&p_in.x, &id.x), (&p_in.y, &id.y), (&p_in.z, &id.z), (&p_in.t, &id.t)] {
            for i in 0..LIMBS {
                builder.assert_zero(first.clone() * (v[i].clone() - AB::Expr::from_i64(c[i])));
            }
        }
        // within a block the point carries over and the base, scalar and flag stay the same
        let inside = AB::Expr::ONE - per[BLOCK_LAST].clone();
        let carried: Vec<AB::Expr> = [out.x.clone(), out.y.clone(), out.z.clone(), out.t.clone()].concat();
        {
            let mut t = builder.when_transition();
            let mut t = t.when(inside);
            for i in 0..4 * LIMBS {
                t.assert_eq(next[P_IN + i], carried[i].clone());
            }
            for i in BASE..BIT {
                t.assert_eq(next[i], local[i]);
            }
            t.assert_eq(next[ACTIVE], local[ACTIVE]);
        }
        // bits to bytes
        builder.assert_zero(per[BYTE_FIRST].clone() * (local[ACC].into() - bit.clone()));
        builder
            .when_transition()
            .when(AB::Expr::ONE - per[BYTE_LAST].clone())
            .assert_eq(next[ACC], local[ACC].into() * AB::Expr::TWO + next[BIT].into());
        let byte = (0..LIMBS).fold(AB::Expr::ZERO, |acc, j| acc + per[SELECT + j].clone() * local[SCALAR + j].into());
        builder.assert_zero(per[BYTE_LAST].clone() * (local[ACC].into() - byte));

        builder.assert_eq(local[FIRST], first.clone());
        builder.assert_eq(local[LAST], per[BLOCK_LAST].clone());
        let first: AB::Expr = local[FIRST].into();

        // the base's limbs are bytes, checked once a block
        for pair in local[BASE..SCALAR].chunks(2) {
            builder.push_interaction(bytes::BUS, [pair[0].into(), pair[1].into()], Count::bounded(first.clone(), 1));
        }

        let mut msg = e(&local[SCALAR..BIT]);
        msg.extend(e(&local[BASE..SCALAR]));
        msg.extend(carried);
        builder.push_interaction(BUS, msg, Count::bounded(local[LAST].into() * local[ACTIVE].into(), 1));
    }
}

/// A scalar multiplication to prove: s (32 bytes, little-endian) times the affine point (x, y).
#[derive(Clone, Debug)]
pub struct Job {
    pub scalar: [u8; 32],
    pub x: BigUint,
    pub y: BigUint,
    pub active: bool,
}

/// The trace for `jobs` (padded with inactive ones to a power of two), and each job's result in extended
/// coordinates, as the bus carries it. The active jobs' products go to `muls`.
pub fn trace<F: Field>(jobs: &[Job], counts: &mut ByteCounts, muls: &mut Vec<fieldmul::Job>) -> (RowMajorMatrix<F>, Vec<Point<i64>>) {
    let mut jobs = jobs.to_vec();
    let (gx, gy) = ed::generator();
    while !jobs.len().is_power_of_two() || jobs.is_empty() {
        jobs.push(Job { scalar: [0; 32], x: gx.clone(), y: gy.clone(), active: false });
    }
    let mut values = F::zero_vec(jobs.len() * BLOCK * WIDTH);
    let mut results = vec![];
    for (job, block) in jobs.iter().zip(values.chunks_mut(BLOCK * WIDTH)) {
        let b = ed::base(&job.x, &job.y);
        let s = BigUint::from_bytes_le(&job.scalar);
        let mut p = ed::identity();
        let mut acc = 0i64;
        let base_limbs: Vec<i64> = [b.x.clone(), b.y.clone(), b.kt.clone()].concat();
        counts.add(&base_limbs.iter().map(|&v| v as u8).collect::<Vec<_>>());
        for (r, row) in block.chunks_mut(WIDTH).enumerate() {
            let bit = ((&s >> (255 - r)) & BigUint::from(1u8) == BigUint::from(1u8)) as i64;
            acc = if r % 8 == 0 { bit } else { 2 * acc + bit };
            let set = |row: &mut [F], at: usize, v: &[i64]| {
                for (i, l) in v.iter().enumerate() {
                    row[at + i] = F::from_i64(*l);
                }
            };
            set(row, P_IN, &[p.x.clone(), p.y.clone(), p.z.clone(), p.t.clone()].concat());
            set(row, BASE, &base_limbs);
            set(row, SCALAR, &job.scalar.map(|v| v as i64));
            row[BIT] = F::from_i64(bit);
            row[ACC] = F::from_i64(acc);
            row[ACTIVE] = F::from_bool(job.active);
            row[FIRST] = F::from_bool(r == 0);
            row[LAST] = F::from_bool(r == BLOCK - 1);
            let mut unasked = vec![];
            let asked = if job.active { &mut *muls } else { &mut unasked };
            let mut o = Witness { row: &mut row[OPS..], pos: 0, counts, muls: Some(asked) };
            p = step(&mut o, &bit, &p, &b);
        }
        if job.active {
            results.push(p.clone());
        }
    }
    (RowMajorMatrix::new(values, WIDTH), results)
}

/// The message an active job's last row sends, as field elements.
pub fn message<F: Field>(job: &Job, out: &Point<i64>) -> Vec<F> {
    let b = ed::base(&job.x, &job.y);
    let mut m: Vec<i64> = job.scalar.map(|v| v as i64).to_vec();
    m.extend([b.x, b.y, b.kt].concat());
    m.extend([out.x.clone(), out.y.clone(), out.z.clone(), out.t.clone()].concat());
    m.into_iter().map(F::from_i64).collect()
}

pub type Limbs = Fe<i64>;
