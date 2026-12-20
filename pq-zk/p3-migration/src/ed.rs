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
use crate::field25519::{self, limbs_of, modulus, p_limbs, Modulus, LIMBS, MUL_COLS};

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
    type T: Clone + core::ops::Add<Output = Self::T> + core::ops::Sub<Output = Self::T> + core::ops::Mul<Output = Self::T>;
    /// The value of `a` mod p when generating the trace; None in the AIR.
    fn value(&self, a: &Fe<Self::T>) -> Option<BigUint>;
    fn tconst(&self, v: i64) -> Self::T;
    /// A bit's value when generating the trace; None in the AIR.
    fn bit_value(&self, b: &Self::T) -> Option<bool>;
    /// A small value when generating the trace; None in the AIR.
    fn t_int(&self, t: &Self::T) -> Option<i64>;
    /// Sends values that must be bytes to the byte table.
    fn range_bytes(&mut self, v: &[Self::T]);
    fn konst(&self, c: &Fe<i64>) -> Fe<Self::T> {
        c.iter().map(|&v| self.tconst(v)).collect()
    }
    /// A value the prover supplies (canonical bytes when generating), in 32 new columns sent to the byte table.
    fn alloc_fe(&mut self, v: Option<BigUint>) -> Fe<Self::T>;
    /// A bit the prover supplies, in a new column constrained to 0 or 1.
    fn alloc_bit(&mut self, v: Option<bool>) -> Self::T;
    /// `n` bytes the prover supplies, sent to the byte table.
    fn alloc_bytes(&mut self, v: Option<Vec<u8>>, n: usize) -> Vec<Self::T>;
    /// `n` values the prover supplies, unchecked here (another table checks them through a bus).
    fn alloc_raw(&mut self, v: Option<Vec<i64>>, n: usize) -> Vec<Self::T>;
    fn assert_t_eq(&mut self, a: &Self::T, b: &Self::T);
    fn assert_fe_eq(&mut self, a: &Fe<Self::T>, b: &Fe<Self::T>) {
        for i in 0..LIMBS {
            self.assert_t_eq(&a[i], &b[i]);
        }
    }
    /// For `a` with byte limbs: a < p, by a + u = p - 1 with u bytes (32 new columns and 31 carry bits).
    fn canonical(&mut self, a: &Fe<Self::T>) {
        self.canonical_mod(&field25519::P, a)
    }
    /// For `a` with byte limbs: a < m.
    fn canonical_mod(&mut self, m: &Modulus, a: &Fe<Self::T>);
    /// The low bit of a's first limb, for a with byte limbs: a_0 = bit + 2 h with h a byte (2 new columns).
    fn parity(&mut self, a: &Fe<Self::T>) -> Self::T;
    /// sum of coeff * value, plus kp * p limb by limb.
    fn lin(&self, terms: &[(i64, &Fe<Self::T>)], kp: i64) -> Fe<Self::T>;
    fn mul(&mut self, a: &Fe<Self::T>, b: &Fe<Self::T>) -> Fe<Self::T> {
        self.mul_mod(&field25519::P, a, b)
    }
    /// a b mod m.
    fn mul_mod(&mut self, m: &Modulus, a: &Fe<Self::T>, b: &Fe<Self::T>) -> Fe<Self::T>;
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
    /// where products go for the field multiplication table to check; None checks them in the row
    pub muls: Option<&'a mut Vec<crate::fieldmul::Job>>,
}

impl<F: Field> Witness<'_, F> {
    fn put(&mut self, v: i64) {
        self.row[self.pos] = F::from_i64(v);
        self.pos += 1;
    }
}

impl<F: Field> Ops for Witness<'_, F> {
    type T = i64;
    fn value(&self, a: &Fe<i64>) -> Option<BigUint> {
        let p = num_bigint::BigInt::from(modulus());
        let v = ((field25519::value(a) % &p) + &p) % &p;
        Some(v.to_biguint().unwrap())
    }
    fn tconst(&self, v: i64) -> i64 {
        v
    }
    fn bit_value(&self, b: &i64) -> Option<bool> {
        Some(*b == 1)
    }
    fn t_int(&self, t: &i64) -> Option<i64> {
        Some(*t)
    }
    fn range_bytes(&mut self, v: &[i64]) {
        self.counts.add(&v.iter().map(|&b| b as u8).collect::<Vec<_>>());
    }
    fn alloc_fe(&mut self, v: Option<BigUint>) -> Fe<i64> {
        let l = limbs_of(&(v.unwrap() % modulus()));
        for &b in &l {
            self.put(b);
        }
        self.counts.add(&l.map(|b| b as u8));
        l.to_vec()
    }
    fn alloc_bytes(&mut self, v: Option<Vec<u8>>, n: usize) -> Vec<i64> {
        let v = v.unwrap();
        assert_eq!(v.len(), n);
        for &b in &v {
            self.put(b as i64);
        }
        self.counts.add(&v);
        v.iter().map(|&b| b as i64).collect()
    }
    fn alloc_raw(&mut self, v: Option<Vec<i64>>, n: usize) -> Vec<i64> {
        let v = v.unwrap();
        assert_eq!(v.len(), n);
        for &b in &v {
            self.put(b);
        }
        v
    }
    fn alloc_bit(&mut self, v: Option<bool>) -> i64 {
        let b = v.unwrap() as i64;
        self.put(b);
        b
    }
    fn assert_t_eq(&mut self, a: &i64, b: &i64) {
        assert_eq!(a, b, "a constraint fails in the trace");
    }
    fn canonical_mod(&mut self, m: &Modulus, a: &Fe<i64>) {
        let pm1 = { let mut v = m.0; v[0] -= 1; v };
        let av = field25519::value(a).to_biguint().unwrap();
        let u = limbs_of(&(field25519::value(&pm1).to_biguint().unwrap() - av));
        for &b in &u {
            self.put(b);
        }
        self.counts.add(&u.map(|b| b as u8));
        let mut c = 0;
        for i in 0..LIMBS - 1 {
            let s = a[i] + u[i] + c;
            c = (s - pm1[i]) / 256;
            self.put(c);
        }
    }
    fn parity(&mut self, a: &Fe<i64>) -> i64 {
        let (b, h) = (a[0] & 1, a[0] >> 1);
        self.put(b);
        self.put(h);
        self.counts.add(&[h as u8]);
        b
    }
    fn lin(&self, terms: &[(i64, &Fe<i64>)], kp: i64) -> Fe<i64> {
        let pl = p_limbs();
        (0..LIMBS).map(|i| terms.iter().map(|(c, v)| c * v[i]).sum::<i64>() + kp * pl[i]).collect()
    }
    fn mul_mod(&mut self, m: &Modulus, a: &Fe<i64>, b: &Fe<i64>) -> Fe<i64> {
        if let Some(jobs) = self.muls.as_deref_mut() {
            let r = field25519::mul_value(m, a, b);
            jobs.push(crate::fieldmul::Job { m: crate::fieldmul::modulus_index(m), a: a.clone(), b: b.clone() });
            for &l in &r {
                self.put(l);
            }
            return r.to_vec();
        }
        let r = field25519::mul_witness_mod(m, a, b, &mut self.row[self.pos..self.pos + MUL_COLS], self.counts);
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
    /// Some(gate): ask the field multiplication table for each product when gate is 1; None checks them in the row
    pub mul_gate: Option<AB::Expr>,
}

impl<AB: AirBuilder + InteractionBuilder> Eval<'_, AB> {
    fn take(&mut self, n: usize) -> Vec<AB::Expr> {
        let v = self.cols[self.pos..self.pos + n].iter().map(|&c| c.into()).collect();
        self.pos += n;
        v
    }
}

impl<AB: AirBuilder + InteractionBuilder> Ops for Eval<'_, AB> {
    type T = AB::Expr;
    fn value(&self, _: &Fe<AB::Expr>) -> Option<BigUint> {
        None
    }
    fn tconst(&self, v: i64) -> AB::Expr {
        AB::Expr::from_i64(v)
    }
    fn bit_value(&self, _: &AB::Expr) -> Option<bool> {
        None
    }
    fn t_int(&self, _: &AB::Expr) -> Option<i64> {
        None
    }
    fn range_bytes(&mut self, v: &[AB::Expr]) {
        crate::bytes::send(self.builder, v);
    }
    fn alloc_fe(&mut self, _: Option<BigUint>) -> Fe<AB::Expr> {
        let v = self.take(LIMBS);
        crate::bytes::send(self.builder, &v);
        v
    }
    fn alloc_bytes(&mut self, _: Option<Vec<u8>>, n: usize) -> Vec<AB::Expr> {
        let v = self.take(n);
        crate::bytes::send(self.builder, &v);
        v
    }
    fn alloc_raw(&mut self, _: Option<Vec<i64>>, n: usize) -> Vec<AB::Expr> {
        self.take(n)
    }
    fn alloc_bit(&mut self, _: Option<bool>) -> AB::Expr {
        let b = self.take(1).pop().unwrap();
        self.builder.assert_bool(b.clone());
        b
    }
    fn assert_t_eq(&mut self, a: &AB::Expr, b: &AB::Expr) {
        self.builder.assert_eq(a.clone(), b.clone());
    }
    fn canonical_mod(&mut self, m: &Modulus, a: &Fe<AB::Expr>) {
        let pm1 = { let mut v = m.0; v[0] -= 1; v };
        let u = self.take(LIMBS);
        crate::bytes::send(self.builder, &u);
        let c = self.take(LIMBS - 1);
        let k256 = AB::Expr::from_u32(256);
        for i in 0..LIMBS {
            self.builder.assert_bool(if i < LIMBS - 1 { c[i].clone() } else { AB::Expr::ZERO });
            let mut lhs = a[i].clone() + u[i].clone();
            if i > 0 {
                lhs += c[i - 1].clone();
            }
            let mut rhs = AB::Expr::from_i64(pm1[i]);
            if i < LIMBS - 1 {
                rhs += c[i].clone() * k256.clone();
            }
            self.builder.assert_eq(lhs, rhs);
        }
    }
    fn parity(&mut self, a: &Fe<AB::Expr>) -> AB::Expr {
        let v = self.take(2);
        self.builder.assert_bool(v[0].clone());
        crate::bytes::send(self.builder, &v[1..]);
        self.builder.assert_eq(a[0].clone(), v[0].clone() + v[1].clone() * AB::Expr::TWO);
        v[0].clone()
    }
    fn lin(&self, terms: &[(i64, &Fe<AB::Expr>)], kp: i64) -> Fe<AB::Expr> {
        let pl = p_limbs();
        (0..LIMBS)
            .map(|i| {
                terms.iter().fold(AB::Expr::from_i64(kp * pl[i]), |acc, (c, v)| acc + v[i].clone() * AB::Expr::from_i64(*c))
            })
            .collect()
    }
    fn mul_mod(&mut self, m: &Modulus, a: &Fe<AB::Expr>, b: &Fe<AB::Expr>) -> Fe<AB::Expr> {
        if let Some(gate) = self.mul_gate.clone() {
            let r = self.take(LIMBS);
            let id = AB::Expr::from_usize(crate::fieldmul::modulus_index(m));
            let msg: Vec<AB::Expr> = core::iter::once(id).chain(a.iter().cloned()).chain(b.iter().cloned()).chain(r.iter().cloned()).collect();
            self.builder.push_interaction(crate::fieldmul::BUS, msg, p3_lookup::Count::bounded(-gate, 1));
            return r;
        }
        let cols = &self.cols[self.pos..self.pos + MUL_COLS];
        self.pos += MUL_COLS;
        field25519::eval_mul_mod(self.builder, m, a, b, cols)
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

/// `a` == 0 mod p, for a non-negative `a`: a * 1 reduces to the limbs of 0.
pub fn assert_zero<O: Ops>(o: &mut O, a: &Fe<O::T>) {
    let one = o.konst(&fe(&BigUint::from(1u8)));
    let z = o.mul(a, &one);
    let zero = o.konst(&vec![0; LIMBS]);
    o.assert_fe_eq(&z, &zero);
}

/// A bit that is 1 exactly when `a` == 0 mod p: a * inv reduces to 1 - bit, and a * bit reduces to 0, with inv
/// the prover's (the inverse of a, or 0).
pub fn zero_flag<O: Ops>(o: &mut O, a: &Fe<O::T>) -> O::T {
    let av = o.value(a);
    let bit = o.alloc_bit(av.as_ref().map(|v| *v == BigUint::from(0u8)));
    let inv_v = av.map(|v| if v == BigUint::from(0u8) { v } else { inv(&v) });
    let i = o.alloc_fe(inv_v);
    let t = o.mul(a, &i);
    let mut want = vec![o.tconst(1) - bit.clone()];
    want.extend((1..LIMBS).map(|_| o.tconst(0)));
    o.assert_fe_eq(&t, &want);
    let mut bv = vec![bit.clone()];
    bv.extend((1..LIMBS).map(|_| o.tconst(0)));
    let z = o.mul(a, &bv);
    let zero = o.konst(&vec![0; LIMBS]);
    o.assert_fe_eq(&z, &zero);
    bit
}

/// The prover's inverse of `a` (which must not be 0 mod p), checked: a * inv reduces to 1.
pub fn inverse<O: Ops>(o: &mut O, a: &Fe<O::T>) -> Fe<O::T> {
    let iv = o.value(a).map(|v| inv(&v));
    let i = o.alloc_fe(iv);
    let t = o.mul(a, &i);
    let one = o.konst(&fe(&BigUint::from(1u8)));
    o.assert_fe_eq(&t, &one);
    i
}

/// The 32-byte encoding of a point: y with the low bit of x in the top bit, both affine and canonical.
pub fn compress<O: Ops>(o: &mut O, pt: &Point<O::T>) -> Fe<O::T> {
    let zi = inverse(o, &pt.z);
    let x = o.mul(&pt.x, &zi);
    let y = o.mul(&pt.y, &zi);
    o.canonical(&x);
    o.canonical(&y);
    let sign = o.parity(&x);
    let mut enc = y;
    enc[LIMBS - 1] = enc[LIMBS - 1].clone() + sign * o.tconst(128);
    enc
}

fn hex(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap()
}

/// (w / x)^((p + 3) / 8), as crypto-ops' divpowm1 computes it.
fn divpowm1(w: &BigUint, x: &BigUint) -> BigUint {
    let p = modulus();
    let x3 = x * x * x % &p;
    let wx7 = w * &x3 * &x3 * x % &p;
    let e = (BigUint::from(1u8) << 252u32) - BigUint::from(3u8);
    w * x3 * wx7.modpow(&e, &p) % p
}

/// crypto-ops' ge_fromfe_frombytes_vartime of the 32 bytes `s`, as an affine point (x, y), limbs not reduced.
///
/// The square root rx = (w / x)^((p + 3) / 8) is the prover's, checked only by rx^8 x^4 = w^4. That leaves rx
/// times any fourth root of unity (1, -1, i, -i), and they all give the same point: -rx is undone by the sign
/// fix at the end, and i rx flips x' = rx^2 x to -x', which swaps the branch taken (w = x' against w = -x', and
/// w = x' i against not) for one whose constant differs by a factor of +-i (fffb1^2 = -fffb2^2,
/// fffb3^2 = -fffb4^2), so the product is the same up to sign. If x = 0 with w != 0 there is no rx, and no proof.
pub fn hash_to_point<O: Ops>(o: &mut O, s: &Fe<O::T>) -> (Fe<O::T>, Fe<O::T>) {
    let ma2 = fe(&hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffc8db3de3c9"));
    let ma = fe(&hex("7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff892e7"));
    let fffb1 = fe(&hex("7e71fbefdad61b1720a9c53741fb19e3d19404a8b92a738d22a76975321c41ee"));
    let fffb2 = fe(&hex("4d061e0a045a2cf691d451b7c0165fbe51de03460456f7dfd2de6483607c9ae0"));
    let fffb3 = fe(&hex("674a110d14c208efb89546403f0da2ed4024ff4ea5964229581b7d8717302c66"));
    let fffb4 = fe(&hex("1a43f3031067dbf926c0f4887ef7432eee46fc08a13f4a49853d1903b6b39186"));
    let sqrtm1 = fe(&hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0"));
    let one = o.konst(&fe(&BigUint::from(1u8)));
    let (ma2, ma, sqrtm1) = (o.konst(&ma2), o.konst(&ma), o.konst(&sqrtm1));

    let uu = o.mul(s, s);
    let v = o.lin(&[(2, &uu)], 0); // < 510
    let w = o.lin(&[(1, &v), (1, &one)], 0); // < 511
    let ww = o.mul(&w, &w);
    let mv = o.mul(&ma2, &v);
    let x = o.lin(&[(1, &ww), (1, &mv)], 0); // < 510

    let rx_v = match (o.value(&w), o.value(&x)) {
        (Some(wv), Some(xv)) => Some(divpowm1(&wv, &xv)),
        _ => None,
    };
    let rx = o.alloc_fe(rx_v);
    let r2 = o.mul(&rx, &rx);
    let r4 = o.mul(&r2, &r2);
    let r8 = o.mul(&r4, &r4);
    let x2 = o.mul(&x, &x);
    let x4 = o.mul(&x2, &x2);
    let w4 = o.mul(&ww, &ww);
    let lhs = o.mul(&r8, &x4);
    let d = o.lin(&[(1, &lhs), (-1, &w4)], 2); // < 765
    assert_zero(o, &d);

    let xp = o.mul(&r2, &x);
    let e1 = o.lin(&[(1, &w), (-1, &xp)], 2); // < 1021
    let f1 = zero_flag(o, &e1);
    let e2 = o.lin(&[(1, &w), (1, &xp)], 0); // < 766
    let f2 = zero_flag(o, &e2);
    let pos_v = o.value(&e1).zip(o.value(&e2)).map(|(a, b)| a == BigUint::from(0u8) || b == BigUint::from(0u8));
    let pos = o.alloc_bit(pos_v);
    let want = f1.clone() + f2.clone() - f1.clone() * f2;
    o.assert_t_eq(&pos, &want);
    let xpp = o.mul(&xp, &sqrtm1);
    let e3 = o.lin(&[(1, &w), (-1, &xpp)], 2); // < 1021
    let f3 = zero_flag(o, &e3);

    let (c1, c2, c3, c4) = (o.konst(&fffb1), o.konst(&fffb2), o.konst(&fffb3), o.konst(&fffb4));
    let k_pos = o.select(&f1, &c2, &c1);
    let k_neg = o.select(&f3, &c4, &c3);
    let k = o.select(&pos, &k_pos, &k_neg);
    let rx2 = o.mul(&rx, &k);
    let uo = o.select(&pos, s, &one);
    let rx3 = o.mul(&rx2, &uo);
    let vo = o.select(&pos, &v, &one);
    let z = o.mul(&ma, &vo);

    // the sign: rx3 is negated when its parity differs from 1 - pos
    o.canonical(&rx3);
    let par = o.parity(&rx3);
    let sign = o.tconst(1) - pos;
    let negb_v = o.bit_value(&par).zip(o.bit_value(&sign)).map(|(a, b)| a != b);
    let negb = o.alloc_bit(negb_v);
    let want = par.clone() + sign.clone() - par * sign * o.tconst(2);
    o.assert_t_eq(&negb, &want);
    let minus = o.lin(&[(-1, &rx3)], 1); // p - rx3, in (-255, 255)
    let rx4 = o.select(&negb, &minus, &rx3);

    let rz = o.lin(&[(1, &z), (1, &w)], 0); // < 766
    let ry = o.lin(&[(1, &z), (-1, &w)], 2); // < 765
    let rx5 = o.mul(&rx4, &rz);
    let zi = inverse(o, &rz);
    (o.mul(&rx5, &zi), o.mul(&ry, &zi))
}

/// P + Q for two points in extended coordinates (add-2008-hwcd-3).
pub fn add_full<O: Ops>(o: &mut O, p: &Point<O::T>, q: &Point<O::T>) -> Point<O::T> {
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
    let tt = o.mul(&p.t, &q.t);
    let k = o.konst(&fe(&(BigUint::from(2u8) * d())));
    let c = o.mul(&tt, &k);
    let z2 = o.lin(&[(2, &p.z)], 0); // < 510
    let dd = o.mul(&z2, &q.z);
    let e = o.lin(&[(1, &b), (-1, &a)], 2);
    let f = o.lin(&[(1, &dd), (-1, &c)], 2);
    let g = o.lin(&[(1, &dd), (1, &c)], 0);
    let h = o.lin(&[(1, &b), (1, &a)], 0);
    Point { x: o.mul(&e, &f), y: o.mul(&g, &h), t: o.mul(&e, &h), z: o.mul(&f, &g) }
}

/// The affine point with this 32-byte encoding, if there is one.
pub fn decompress(enc: &[u8; 32]) -> Option<(BigUint, BigUint)> {
    let p = modulus();
    let mut yb = *enc;
    let sign = yb[31] >> 7;
    yb[31] &= 0x7f;
    let y = BigUint::from_bytes_le(&yb);
    if y >= p {
        return None;
    }
    let y2 = &y * &y % &p;
    let u = (&y2 + &p - BigUint::from(1u8)) % &p;
    let v = (d() * &y2 + BigUint::from(1u8)) % &p;
    let x2 = u * inv(&v) % &p;
    // p = 5 mod 8: x = x2^((p + 3) / 8), times sqrt(-1) if that squares to -x2
    let mut x = x2.modpow(&((&p + BigUint::from(3u8)) >> 3u32), &p);
    if &x * &x % &p != x2 {
        let sqrtm1 = BigUint::from(2u8).modpow(&((&p - BigUint::from(1u8)) >> 2u32), &p);
        x = x * sqrtm1 % &p;
    }
    if &x * &x % &p != x2 {
        return None;
    }
    if (x.to_bytes_le()[0] & 1) != sign {
        x = (&p - x) % &p;
    }
    Some((x, y))
}

/// a mod l as canonical bytes: a * 1 mod l, checked below l. `a` must be non-negative with limbs below 2^11.
pub fn reduce_l<O: Ops>(o: &mut O, a: &Fe<O::T>) -> Fe<O::T> {
    let one = o.konst(&fe(&BigUint::from(1u8)));
    let r = o.mul_mod(&field25519::L, a, &one);
    o.canonical_mod(&field25519::L, &r);
    r
}

/// The even square root of (y^2 - 1) / (d y^2 + 1), the x that decompression negates for a set sign bit.
pub fn even_root(y: &BigUint) -> Option<BigUint> {
    let p = modulus();
    let y = y % &p;
    let y2 = &y * &y % &p;
    let u = (&y2 + &p - BigUint::from(1u8)) % &p;
    let v = (d() * &y2 + BigUint::from(1u8)) % &p;
    let x2 = u * inv(&v) % &p;
    let mut x = x2.modpow(&((&p + BigUint::from(3u8)) >> 3u32), &p);
    if &x * &x % &p != x2 {
        let sqrtm1 = BigUint::from(2u8).modpow(&((&p - BigUint::from(1u8)) >> 2u32), &p);
        x = x * sqrtm1 % &p;
    }
    if &x * &x % &p != x2 {
        return None;
    }
    if x.bit(0) {
        x = (&p - x) % &p;
    }
    Some(x)
}

/// An encoded point as decompression reads it (y with the top bit cleared, any y below 2^255, sign negating
/// the even root), with the affine point it gives: (x0, x canonical, y mod p). Checks: x0 even and canonical,
/// x = sign ? -x0 : x0, and -x^2 + y^2 = 1 + d x^2 y^2.
pub struct Decompressed<T> {
    pub x: Fe<T>,
    pub y: Fe<T>,
    pub kt: Fe<T>,
}

pub fn decompress_ops<O: Ops>(o: &mut O, r: &Fe<O::T>) -> Decompressed<O::T> {
    let one = o.konst(&fe(&BigUint::from(1u8)));
    let sgn_v = o.t_int(&r[LIMBS - 1]).map(|v| v >= 128);
    let sgn = o.alloc_bit(sgn_v);
    let top = r[LIMBS - 1].clone() - sgn.clone() * o.tconst(128);
    o.range_bytes(&[top.clone() * o.tconst(2)]);
    let mut ry = r.clone();
    ry[LIMBS - 1] = top;
    let yv = o.value(&ry);
    let x0 = o.alloc_fe(yv.map(|y| even_root(&y).unwrap_or_default()));
    o.canonical(&x0);
    let par = o.parity(&x0);
    let zero = o.tconst(0);
    o.assert_t_eq(&par, &zero);
    let minus = o.lin(&[(-1, &x0)], 1); // p - x0, in (-255, 255)
    let xs = o.select(&sgn, &minus, &x0);
    let x = o.mul(&xs, &one);
    let y = o.mul(&ry, &one);
    let xx = o.mul(&x, &x);
    let yy = o.mul(&y, &y);
    let xxyy = o.mul(&xx, &yy);
    let dk = o.konst(&fe(&d()));
    let dt = o.mul(&xxyy, &dk);
    let e = o.lin(&[(1, &yy), (-1, &xx), (-1, &one), (-1, &dt)], 4); // < 1275
    assert_zero(o, &e);
    let xy = o.mul(&x, &y);
    let k = o.konst(&fe(&(BigUint::from(2u8) * d())));
    let kt = o.mul(&xy, &k);
    Decompressed { x, y, kt }
}
