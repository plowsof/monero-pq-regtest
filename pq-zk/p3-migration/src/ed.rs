//! Ed25519 point formulas in extended coordinates (X : Y : Z : T), a = -1, written once over `Ops`: the trace
//! generator runs them on integers and fills the columns, the AIR runs them on expressions and adds the
//! constraints, reading the same columns in the same order.
//!
//! Inputs to a multiplication are sums of earlier results with small coefficients, plus a multiple of p so the
//! value stays positive; every limb stays below 2^11 (the multiplication's bound), as the comment at each sum says.

use num_bigint::BigUint;
use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;

use crate::bytes::ByteCounts;
use crate::field25519::{self, limbs_of, modulus, p_limbs, LIMBS, MUL_COLS};

pub type Fe<T> = Vec<T>;

#[derive(Clone, Debug)]
pub struct Point<T> {
    pub x: Fe<T>,
    pub y: Fe<T>,
    pub z: Fe<T>,
    pub t: Fe<T>,
}

/// An affine base point with k t = 2 d x y, as the mixed addition takes it.
#[derive(Clone, Debug)]
pub struct Base<T> {
    pub x: Fe<T>,
    pub y: Fe<T>,
    pub kt: Fe<T>,
}

pub trait Ops {
    type T: Clone;
    /// sum of coeff * value, plus kp * p limb by limb.
    fn lin(&self, terms: &[(i64, &Fe<Self::T>)], kp: i64) -> Fe<Self::T>;
    fn mul(&mut self, a: &Fe<Self::T>, b: &Fe<Self::T>) -> Fe<Self::T>;
    /// `one` if bit is 1, else `zero`, in 32 new columns.
    fn select(&mut self, bit: &Self::T, one: &Fe<Self::T>, zero: &Fe<Self::T>) -> Fe<Self::T>;
}

/// Columns `double` takes.
pub const DOUBLE_COLS: usize = 8 * MUL_COLS;
/// Columns `add` takes.
pub const ADD_COLS: usize = 7 * MUL_COLS;

/// 2P (dbl-2008-hwcd). Results are bytes, so the sums below stay under 2^11.
pub fn double<O: Ops>(o: &mut O, p: &Point<O::T>) -> Point<O::T> {
    let a = o.mul(&p.x, &p.x);
    let b = o.mul(&p.y, &p.y);
    let zz = o.mul(&p.z, &p.z);
    let xy = o.lin(&[(1, &p.x), (1, &p.y)], 0); // < 510
    let s = o.mul(&xy, &xy);
    let e = o.lin(&[(1, &s), (-1, &a), (-1, &b)], 4); // (X+Y)^2 - A - B, in (-510, 1275)
    let g = o.lin(&[(1, &b), (-1, &a)], 2); // D + B with D = -A, in (-255, 765)
    let f = o.lin(&[(1, &b), (-1, &a), (-2, &zz)], 6); // G - 2 Z^2, in (-765, 1785)
    let h = o.lin(&[(-1, &a), (-1, &b)], 4); // D - B, in (-510, 1020)
    Point { x: o.mul(&e, &f), y: o.mul(&g, &h), t: o.mul(&e, &h), z: o.mul(&f, &g) }
}

/// P + B for an affine B (add-2008-hwcd-3 with Z2 = 1).
pub fn add<O: Ops>(o: &mut O, p: &Point<O::T>, q: &Base<O::T>) -> Point<O::T> {
    let a = {
        let l = o.lin(&[(1, &p.y), (-1, &p.x)], 2); // < 765
        let r = o.lin(&[(1, &q.y), (-1, &q.x)], 2);
        o.mul(&l, &r)
    };
    let b = {
        let l = o.lin(&[(1, &p.y), (1, &p.x)], 0); // < 510
        let r = o.lin(&[(1, &q.y), (1, &q.x)], 0);
        o.mul(&l, &r)
    };
    let c = o.mul(&p.t, &q.kt);
    let e = o.lin(&[(1, &b), (-1, &a)], 2); // < 765
    let f = o.lin(&[(2, &p.z), (-1, &c)], 2); // < 1020
    let g = o.lin(&[(2, &p.z), (1, &c)], 0); // < 765
    let h = o.lin(&[(1, &b), (1, &a)], 0); // < 510
    Point { x: o.mul(&e, &f), y: o.mul(&g, &h), t: o.mul(&e, &h), z: o.mul(&f, &g) }
}

/// The trace generator's `Ops`: integers, writing each new column in turn.
pub struct Witness<'a, F> {
    pub row: &'a mut [F],
    pub pos: usize,
    pub counts: &'a mut ByteCounts,
}

impl<F: Field> Ops for Witness<'_, F> {
    type T = i64;
    fn lin(&self, terms: &[(i64, &Fe<i64>)], kp: i64) -> Fe<i64> {
        let pl = p_limbs();
        (0..LIMBS).map(|i| terms.iter().map(|(c, v)| c * v[i]).sum::<i64>() + kp * pl[i]).collect()
    }
    fn mul(&mut self, a: &Fe<i64>, b: &Fe<i64>) -> Fe<i64> {
        let r = field25519::mul_witness(a, b, &mut self.row[self.pos..self.pos + MUL_COLS], self.counts);
        self.pos += MUL_COLS;
        r.to_vec()
    }
    fn select(&mut self, bit: &i64, one: &Fe<i64>, zero: &Fe<i64>) -> Fe<i64> {
        let v = if *bit == 1 { one.clone() } else { zero.clone() };
        for (o, l) in self.row[self.pos..self.pos + LIMBS].iter_mut().zip(&v) {
            *o = F::from_i64(*l);
        }
        self.pos += LIMBS;
        v
    }
}

/// The AIR's `Ops`: expressions over the row's columns, constraining each.
pub struct Eval<'a, AB: AirBuilder> {
    pub builder: &'a mut AB,
    pub cols: &'a [AB::Var],
    pub pos: usize,
}

impl<AB: AirBuilder + InteractionBuilder> Ops for Eval<'_, AB> {
    type T = AB::Expr;
    fn lin(&self, terms: &[(i64, &Fe<AB::Expr>)], kp: i64) -> Fe<AB::Expr> {
        let pl = p_limbs();
        (0..LIMBS)
            .map(|i| {
                terms.iter().fold(AB::Expr::from_i64(kp * pl[i]), |acc, (c, v)| acc + v[i].clone() * AB::Expr::from_i64(*c))
            })
            .collect()
    }
    fn mul(&mut self, a: &Fe<AB::Expr>, b: &Fe<AB::Expr>) -> Fe<AB::Expr> {
        let cols = &self.cols[self.pos..self.pos + MUL_COLS];
        self.pos += MUL_COLS;
        field25519::eval_mul(self.builder, a, b, cols)
    }
    fn select(&mut self, bit: &AB::Expr, one: &Fe<AB::Expr>, zero: &Fe<AB::Expr>) -> Fe<AB::Expr> {
        let cols = &self.cols[self.pos..self.pos + LIMBS];
        self.pos += LIMBS;
        for i in 0..LIMBS {
            self.builder.assert_eq(cols[i], zero[i].clone() + bit.clone() * (one[i].clone() - zero[i].clone()));
        }
        cols.iter().map(|&v| v.into()).collect()
    }
}

pub fn fe(v: &BigUint) -> Fe<i64> {
    limbs_of(&(v % modulus())).to_vec()
}

pub fn inv(v: &BigUint) -> BigUint {
    let p = modulus();
    v.modpow(&(&p - BigUint::from(2u8)), &p)
}

/// d = -121665 / 121666.
pub fn d() -> BigUint {
    let p = modulus();
    (&p - BigUint::from(121665u32)) * inv(&BigUint::from(121666u32)) % &p
}

/// The base for an affine point (x, y).
pub fn base(x: &BigUint, y: &BigUint) -> Base<i64> {
    let p = modulus();
    let kt = BigUint::from(2u8) * d() * x * y % &p;
    Base { x: fe(x), y: fe(y), kt: fe(&kt) }
}

pub fn identity() -> Point<i64> {
    let one = fe(&BigUint::from(1u8));
    let zero = vec![0; LIMBS];
    Point { x: zero.clone(), y: one.clone(), z: one, t: zero }
}

/// Affine (x, y) of a point given in extended coordinates.
pub fn affine(pt: &Point<i64>) -> (BigUint, BigUint) {
    let p = modulus();
    let get = |v: &Fe<i64>| field25519::value(v).to_biguint().unwrap() % &p;
    let zi = inv(&get(&pt.z));
    (get(&pt.x) * &zi % &p, get(&pt.y) * &zi % &p)
}

/// The Ed25519 base point.
pub fn generator() -> (BigUint, BigUint) {
    let p = modulus();
    let y = BigUint::from(4u8) * inv(&BigUint::from(5u8)) % &p;
    let x = BigUint::parse_bytes(b"216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a", 16).unwrap();
    assert_eq!(x.clone() * &x % &p, {
        // x^2 = (y^2 - 1) / (d y^2 + 1)
        let y2 = &y * &y % &p;
        (&y2 + &p - BigUint::from(1u8)) * inv(&((d() * &y2 + BigUint::from(1u8)) % &p)) % &p
    });
    (x, y)
}
