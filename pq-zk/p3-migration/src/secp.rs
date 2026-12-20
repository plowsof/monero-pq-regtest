//! Fixed-base scalar multiplication on secp256k1: k G for a 256-bit scalar k, in a block of 256 rows, one bit a row
//! from the top. Row r adds 2^(255 - r) G, from fixed columns, to the running point if its bit is 1, so there is no
//! doubling. The point is projective (X : Y : Z), starting from (0 : 1 : 0), and the addition is the complete mixed
//! formula for a = 0 (Renes, Costello and Batina 2016, algorithm 8): it is right for any running point, the point
//! at infinity included, as long as the added point is not infinity, and 2^i G never is.
//!
//! The last row of an active block sends (k, X, Y, Z) on the "secp" bus; the receiver normalises. The bits are tied
//! to k's bytes as in the Ed25519 table: within each group of 8 rows, acc = 2 acc + bit, and on the eighth row acc
//! equals the byte the row's position picks.

use std::borrow::Cow;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::ByteCounts;
use crate::ed::{Eval, Fe, Ops, Witness};
use crate::field25519::{limbs_of, Modulus, LIMBS, MUL_COLS, SECP_P};

pub const BUS: &str = "secp";
pub const BLOCK: usize = 256;

const P_IN: usize = 0; // X, Y, Z
const SCALAR: usize = P_IN + 3 * LIMBS;
const BIT: usize = SCALAR + LIMBS;
const ACC: usize = BIT + 1;
const ACTIVE: usize = ACC + 1;
/// Copies of the block's first and last row flags: bus counts cannot read periodic columns.
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
const OPS: usize = LAST + 1;
/// Multiplications in one addition.
const MULS: usize = 13;
pub const WIDTH: usize = OPS + MULS * MUL_COLS + 3 * LIMBS;

// periodic columns
const BLOCK_FIRST: usize = 0;
const BLOCK_LAST: usize = 1;
const BYTE_FIRST: usize = 2;
const BYTE_LAST: usize = 3;
const SELECT: usize = 4;
const GX: usize = SELECT + LIMBS;
const GY: usize = GX + LIMBS;

fn hex(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap()
}

pub fn p() -> BigUint {
    SECP_P.big()
}

pub fn generator() -> (BigUint, BigUint) {
    (
        hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        hex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
    )
}

/// Affine doubling, for the fixed columns.
fn double_affine(x: &BigUint, y: &BigUint) -> (BigUint, BigUint) {
    let p = p();
    let inv = |v: &BigUint| v.modpow(&(&p - BigUint::from(2u8)), &p);
    let l = BigUint::from(3u8) * x * x % &p * inv(&(BigUint::from(2u8) * y % &p)) % &p;
    let x3 = (&l * &l + BigUint::from(2u8) * (&p - x)) % &p;
    let y3 = (&l * ((x + &p - &x3) % &p) + &p - y) % &p;
    (x3, y3)
}

/// 2^i G for i = 0..256.
fn powers() -> Vec<(BigUint, BigUint)> {
    let mut v = vec![generator()];
    for _ in 1..256 {
        let (x, y) = v.last().unwrap();
        v.push(double_affine(x, y));
    }
    v
}

#[derive(Clone, Debug)]
pub struct SecpMul<F> {
    periodic: Vec<Vec<F>>,
}

impl<F: Field> Default for SecpMul<F> {
    fn default() -> Self {
        let col = |f: &dyn Fn(usize) -> bool| (0..BLOCK).map(|r| F::from_bool(f(r))).collect::<Vec<F>>();
        let mut periodic = vec![col(&|r| r == 0), col(&|r| r == BLOCK - 1), col(&|r| r % 8 == 0), col(&|r| r % 8 == 7)];
        // byte j of the scalar is consumed on rows 8 (31 - j) .. 8 (31 - j) + 7
        for j in 0..LIMBS {
            periodic.push(col(&|r| r / 8 == 31 - j));
        }
        // row r adds 2^(255 - r) G
        let pw = powers();
        let pts: Vec<([i64; LIMBS], [i64; LIMBS])> = (0..BLOCK).map(|r| (limbs_of(&pw[255 - r].0), limbs_of(&pw[255 - r].1))).collect();
        for i in 0..LIMBS {
            periodic.push(pts.iter().map(|p| F::from_i64(p.0[i])).collect());
        }
        for i in 0..LIMBS {
            periodic.push(pts.iter().map(|p| F::from_i64(p.1[i])).collect());
        }
        Self { periodic }
    }
}

impl<F: Field> BaseAir<F> for SecpMul<F> {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

/// A projective point.
#[derive(Clone, Debug)]
pub struct Proj<T> {
    pub x: Fe<T>,
    pub y: Fe<T>,
    pub z: Fe<T>,
}

fn konst<O: Ops>(o: &O, v: u64) -> Fe<O::T> {
    o.konst(&limbs_of(&BigUint::from(v)).to_vec())
}

/// P + Q for an affine Q (not infinity), a = 0, b3 = 3 b = 21.
///
/// Multiplication inputs are bytes (results) or small sums of them with a multiple of p, so every limb stays
/// below 2^11 and every value positive; the comments give each sum's limb range. The outputs are sums: X in
/// (-255, 765), Y and Z in [0, 510].
pub fn add<O: Ops>(o: &mut O, a: &Proj<O::T>, qx: &Fe<O::T>, qy: &Fe<O::T>) -> Proj<O::T> {
    let m = &SECP_P;
    let p = o.konst(&m.0.to_vec());
    let b3 = konst(o, 21);
    let t0 = o.mul_mod(m, &a.x, qx);
    let t1 = o.mul_mod(m, &a.y, qy);
    let s_q = o.lin(&[(1, qx), (1, qy)], 0); // [0, 510]
    let s_p = o.lin(&[(1, &a.x), (1, &a.y)], 0); // (-255, 1275)
    let t3 = o.mul_mod(m, &s_q, &s_p);
    let t3 = o.lin(&[(1, &t3), (-1, &t0), (-1, &t1), (3, &p)], 0); // (-510, 1020): t3 - t0 - t1
    let t4 = o.mul_mod(m, qy, &a.z);
    let t4 = o.lin(&[(1, &t4), (1, &a.y)], 0); // [0, 765]
    let y3 = o.mul_mod(m, qx, &a.z);
    let y3 = o.lin(&[(1, &y3), (1, &a.x)], 0); // (-255, 1020)
    let t0 = o.lin(&[(3, &t0)], 0); // [0, 765]
    let t2 = o.mul_mod(m, &b3, &a.z);
    let z3 = o.lin(&[(1, &t1), (1, &t2)], 0); // [0, 510]
    let t1 = o.lin(&[(1, &t1), (-1, &t2), (2, &p)], 0); // (-255, 765)
    let y3 = o.mul_mod(m, &b3, &y3);
    let x3 = o.mul_mod(m, &t4, &y3);
    let t2 = o.mul_mod(m, &t3, &t1);
    let x3 = o.lin(&[(1, &t2), (-1, &x3), (2, &p)], 0); // (-255, 765)
    let y3 = o.mul_mod(m, &y3, &t0);
    let t1 = o.mul_mod(m, &t1, &z3);
    let y3 = o.lin(&[(1, &t1), (1, &y3)], 0); // [0, 510]
    let t0 = o.mul_mod(m, &t0, &t3);
    let z3 = o.mul_mod(m, &z3, &t4);
    let z3 = o.lin(&[(1, &z3), (1, &t0)], 0); // [0, 510]
    Proj { x: x3, y: y3, z: z3 }
}

/// One row: add, and keep the sum if the bit is 1.
fn step<O: Ops>(o: &mut O, bit: &O::T, a: &Proj<O::T>, qx: &Fe<O::T>, qy: &Fe<O::T>) -> Proj<O::T> {
    let s = add(o, a, qx, qy);
    Proj { x: o.select(bit, &s.x, &a.x), y: o.select(bit, &s.y, &a.y), z: o.select(bit, &s.z, &a.z) }
}

pub fn identity() -> Proj<i64> {
    let z = vec![0i64; LIMBS];
    let mut one = z.clone();
    one[0] = 1;
    Proj { x: z.clone(), y: one, z }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SecpMul<AB::F>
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
        let p_in = Proj { x: e(&local[P_IN..P_IN + LIMBS]), y: e(&local[P_IN + LIMBS..P_IN + 2 * LIMBS]), z: e(&local[P_IN + 2 * LIMBS..SCALAR]) };
        let qx = per[GX..GX + LIMBS].to_vec();
        let qy = per[GY..GY + LIMBS].to_vec();

        let out = {
            let mut o = Eval { builder: &mut *builder, cols: &local[OPS..], pos: 0, mul_gate: None };
            let out = step(&mut o, &bit, &p_in, &qx, &qy);
            debug_assert_eq!(o.pos, WIDTH - OPS);
            out
        };

        // a block starts from (0 : 1 : 0)
        let id = identity();
        let first = per[BLOCK_FIRST].clone();
        for (v, c) in [(&p_in.x, &id.x), (&p_in.y, &id.y), (&p_in.z, &id.z)] {
            for i in 0..LIMBS {
                builder.assert_zero(first.clone() * (v[i].clone() - AB::Expr::from_i64(c[i])));
            }
        }
        // within a block the point carries over and the scalar and flag stay the same
        let inside = AB::Expr::ONE - per[BLOCK_LAST].clone();
        let carried: Vec<AB::Expr> = [out.x.clone(), out.y.clone(), out.z.clone()].concat();
        {
            let mut t = builder.when_transition();
            let mut t = t.when(inside);
            for i in 0..3 * LIMBS {
                t.assert_eq(next[P_IN + i], carried[i].clone());
            }
            for i in SCALAR..BIT {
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
        builder.assert_eq(local[FIRST], first);
        builder.assert_eq(local[LAST], per[BLOCK_LAST].clone());

        let mut msg = e(&local[SCALAR..BIT]);
        msg.extend(carried);
        builder.push_interaction(BUS, msg, Count::bounded(local[LAST].into() * local[ACTIVE].into(), 1));
    }
}

/// The trace for these scalars (32 bytes, little-endian; padded with inactive blocks to a power of two), and each
/// active one's k G as the bus carries it.
pub fn trace<F: Field>(scalars: &[[u8; 32]], counts: &mut ByteCounts) -> (RowMajorMatrix<F>, Vec<Proj<i64>>) {
    let mut jobs: Vec<([u8; 32], bool)> = scalars.iter().map(|s| (*s, true)).collect();
    while !jobs.len().is_power_of_two() || jobs.is_empty() {
        jobs.push(([0; 32], false));
    }
    let pw = powers();
    let mut values = F::zero_vec(jobs.len() * BLOCK * WIDTH);
    let mut results = vec![];
    for ((scalar, active), block) in jobs.iter().zip(values.chunks_mut(BLOCK * WIDTH)) {
        let s = BigUint::from_bytes_le(scalar);
        let mut pt = identity();
        let mut acc = 0i64;
        for (r, row) in block.chunks_mut(WIDTH).enumerate() {
            let bit = ((&s >> (255 - r)) & BigUint::from(1u8) == BigUint::from(1u8)) as i64;
            acc = if r % 8 == 0 { bit } else { 2 * acc + bit };
            let set = |row: &mut [F], at: usize, v: &[i64]| {
                for (i, l) in v.iter().enumerate() {
                    row[at + i] = F::from_i64(*l);
                }
            };
            set(row, P_IN, &[pt.x.clone(), pt.y.clone(), pt.z.clone()].concat());
            set(row, SCALAR, &scalar.map(|v| v as i64));
            row[BIT] = F::from_i64(bit);
            row[ACC] = F::from_i64(acc);
            row[ACTIVE] = F::from_bool(*active);
            row[FIRST] = F::from_bool(r == 0);
            row[LAST] = F::from_bool(r == BLOCK - 1);
            let (qx, qy) = (limbs_of(&pw[255 - r].0).to_vec(), limbs_of(&pw[255 - r].1).to_vec());
            let mut o = Witness { row: &mut row[OPS..], pos: 0, counts, muls: None };
            pt = step(&mut o, &bit, &pt, &qx, &qy);
        }
        if *active {
            results.push(pt.clone());
        }
    }
    (RowMajorMatrix::new(values, WIDTH), results)
}

/// The message an active block's last row sends.
pub fn message<F: Field>(scalar: &[u8; 32], out: &Proj<i64>) -> Vec<F> {
    let mut m: Vec<i64> = scalar.map(|v| v as i64).to_vec();
    m.extend([out.x.clone(), out.y.clone(), out.z.clone()].concat());
    m.into_iter().map(F::from_i64).collect()
}

/// The value of limbs (which may be negative) mod `m`.
pub fn value_mod(m: &Modulus, limbs: &[i64]) -> BigUint {
    let v = crate::field25519::value(limbs);
    let mb = num_bigint::BigInt::from(m.big());
    (((v % &mb) + &mb) % &mb).to_biguint().unwrap()
}

/// The affine (x, y) of a projective point.
pub fn affine(pt: &Proj<i64>) -> (BigUint, BigUint) {
    let p = p();
    let z = value_mod(&SECP_P, &pt.z);
    let zi = z.modpow(&(&p - BigUint::from(2u8)), &p);
    (value_mod(&SECP_P, &pt.x) * &zi % &p, value_mod(&SECP_P, &pt.y) * &zi % &p)
}
