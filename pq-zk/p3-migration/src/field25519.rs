//! Multiplication modulo p = 2^255 - 19, or the group order l, inside a row, on 32 limbs of 8 bits (little-endian).
//!
//! The inputs a and b are limb vectors whose limbs may be any integers of size below 2^11 (sums and differences of
//! results, plus multiples of p to keep the value positive); their values must be non-negative. The prover gives
//! r (32 bytes), q (34 bytes) and 64 carries, and the row checks, at each of the 65 limb positions i,
//!
//! ```text
//! sum_{j+k=i} a_j b_k - r_i - sum_{j+k=i} q_j p_k + c_{i-1} - 256 c_i = 0,
//! ```
//!
//! with c_{-1} = c_64 = 0. A carry is lo + 256 mid + 65536 hi - 2^20, with lo, mid and 8 hi sent to the byte
//! table, so every carry is below 2^21 in size whatever the prover puts there. Then each equation is below 2^29.5
//! in size (32 * 2^22 + 34 * 2^16 + 2^29 + 2^21), less than half the KoalaBear modulus, so it holds over the
//! integers, and summed with weights 256^i they give a b = r + q p. r is a sum of bytes, so below 2^256, but not
//! necessarily below p: values that must be the one encoding of their residue get that check where they are used.

use num_bigint::{BigInt, BigUint, Sign};
use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;

use crate::bytes::{self, ByteCounts};

pub const LIMBS: usize = 32;
pub const Q_LIMBS: usize = 34;
pub const CARRIES: usize = Q_LIMBS + LIMBS - 2;
/// Columns a multiplication owns: r, q, and each carry as three parts.
pub const MUL_COLS: usize = LIMBS + Q_LIMBS + 3 * CARRIES;
/// The largest limb size the inputs may have.
pub const INPUT_LIMB_BOUND: i64 = 1 << 11;
const OFFSET: i64 = 1 << 20;

/// A modulus below 2^256, as limbs.
#[derive(Clone, Copy, Debug)]
pub struct Modulus(pub [i64; LIMBS]);

impl Modulus {
    pub fn big(&self) -> BigUint {
        BigUint::from_bytes_le(&self.0.map(|v| v as u8))
    }
}

const fn hex_digit(c: u8) -> u8 {
    if c <= b'9' {
        c - b'0'
    } else {
        c - b'a' + 10
    }
}

pub const fn le(hex_be: &[u8; 64]) -> [i64; LIMBS] {
    let mut out = [0i64; LIMBS];
    let mut i = 0;
    while i < LIMBS {
        let hi = hex_be[2 * (31 - i)];
        let lo = hex_be[2 * (31 - i) + 1];
        out[i] = (hex_digit(hi) * 16 + hex_digit(lo)) as i64;
        i += 1;
    }
    out
}

/// p = 2^255 - 19.
pub const P: Modulus = Modulus(le(b"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"));
/// secp256k1's field prime, 2^256 - 2^32 - 977.
pub const SECP_P: Modulus = Modulus(le(b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"));
/// secp256k1's group order.
pub const SECP_N: Modulus = Modulus(le(b"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
/// l = 2^252 + 27742317777372353535851937790883648493, the order of the base point.
pub const L: Modulus = Modulus(le(b"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"));

pub fn modulus() -> BigUint {
    P.big()
}

pub fn p_limbs() -> [i64; LIMBS] {
    P.0
}

pub fn to_bytes<const N: usize>(v: &BigUint) -> [u8; N] {
    let b = v.to_bytes_le();
    assert!(b.len() <= N, "value too big for {N} bytes");
    let mut out = [0u8; N];
    out[..b.len()].copy_from_slice(&b);
    out
}

pub fn limbs_of(v: &BigUint) -> [i64; LIMBS] {
    to_bytes::<LIMBS>(v).map(|b| b as i64)
}

pub fn value(limbs: &[i64]) -> BigInt {
    limbs.iter().rev().fold(BigInt::from(0), |acc, &l| (acc << 8u32) + BigInt::from(l))
}

/// The prover's columns for r = a b mod p, written into `out` (MUL_COLS long); records the bytes sent. Returns r.
pub fn mul_witness<F: Field>(a: &[i64], b: &[i64], out: &mut [F], counts: &mut ByteCounts) -> [i64; LIMBS] {
    mul_witness_mod(&P, a, b, out, counts)
}

/// `mul_witness` modulo m.
pub fn mul_witness_mod<F: Field>(m: &Modulus, a: &[i64], b: &[i64], out: &mut [F], counts: &mut ByteCounts) -> [i64; LIMBS] {
    assert!(a.iter().chain(b).all(|l| l.abs() < INPUT_LIMB_BOUND), "an input limb is too big");
    let (sign, prod) = (value(a) * value(b)).into_parts();
    assert!(sign != Sign::Minus, "a negative input");
    let p = m.big();
    let r: [u8; LIMBS] = to_bytes(&(&prod % &p));
    let q: [u8; Q_LIMBS] = to_bytes(&(&prod / &p));
    let pl = m.0;
    let mut carries = [0i64; CARRIES];
    let mut carry = 0i64;
    for i in 0..=CARRIES {
        let mut s = carry;
        for j in i.saturating_sub(LIMBS - 1)..=i.min(LIMBS - 1) {
            s += a[j] * b[i - j];
        }
        if i < LIMBS {
            s -= r[i] as i64;
        }
        for j in i.saturating_sub(LIMBS - 1)..=i.min(Q_LIMBS - 1) {
            s -= q[j] as i64 * pl[i - j];
        }
        if i < CARRIES {
            assert_eq!(s % 256, 0);
            carry = s / 256;
            assert!(carry.abs() < OFFSET, "carry out of range");
            carries[i] = carry;
        } else {
            assert_eq!(s, 0);
        }
    }
    let mut cols = Vec::with_capacity(MUL_COLS);
    cols.extend(r.iter().map(|&v| v as u32));
    cols.extend(q.iter().map(|&v| v as u32));
    let stored: Vec<u32> = carries.iter().map(|c| (c + OFFSET) as u32).collect();
    cols.extend(stored.iter().map(|v| v & 0xff));
    cols.extend(stored.iter().map(|v| (v >> 8) & 0xff));
    cols.extend(stored.iter().map(|v| v >> 16));
    for (o, v) in out.iter_mut().zip(&cols) {
        *o = F::from_u32(*v);
    }
    let mut sent: Vec<u8> = cols[..LIMBS + Q_LIMBS + 2 * CARRIES].iter().map(|&v| v as u8).collect();
    sent.extend(cols[LIMBS + Q_LIMBS + 2 * CARRIES..].iter().map(|&v| (v * 8) as u8));
    counts.add(&sent);
    r.map(|v| v as i64)
}

/// a b mod m, with the checks `mul_witness_mod` makes on its inputs.
pub fn mul_value(m: &Modulus, a: &[i64], b: &[i64]) -> [i64; LIMBS] {
    assert!(a.iter().chain(b).all(|l| l.abs() < INPUT_LIMB_BOUND), "an input limb is too big");
    let (sign, prod) = (value(a) * value(b)).into_parts();
    assert!(sign != Sign::Minus, "a negative input");
    to_bytes::<LIMBS>(&(&prod % &m.big())).map(|v| v as i64)
}

/// The constraints for r = a b mod p, with `cols` (MUL_COLS long) the multiplication's own columns. Returns r.
pub fn eval_mul<AB: AirBuilder + InteractionBuilder>(builder: &mut AB, a: &[AB::Expr], b: &[AB::Expr], cols: &[AB::Var]) -> Vec<AB::Expr> {
    eval_mul_mod(builder, &P, a, b, cols)
}

/// `eval_mul` modulo m.
pub fn eval_mul_mod<AB: AirBuilder + InteractionBuilder>(builder: &mut AB, m: &Modulus, a: &[AB::Expr], b: &[AB::Expr], cols: &[AB::Var]) -> Vec<AB::Expr> {
    let pl: Vec<AB::Expr> = m.0.iter().map(|&v| AB::Expr::from_i64(v)).collect();
    eval_mul_limbs(builder, &pl, a, b, cols)
}

/// `eval_mul` modulo the value with limbs `pl`, which may be expressions (the field multiplication table's).
pub fn eval_mul_limbs<AB: AirBuilder + InteractionBuilder>(builder: &mut AB, pl: &[AB::Expr], a: &[AB::Expr], b: &[AB::Expr], cols: &[AB::Var]) -> Vec<AB::Expr> {
    assert_eq!(cols.len(), MUL_COLS);
    let r: Vec<AB::Expr> = cols[..LIMBS].iter().map(|&v| v.into()).collect();
    let q = &cols[LIMBS..LIMBS + Q_LIMBS];
    let c = &cols[LIMBS + Q_LIMBS..];
    let carry = |i: usize| -> AB::Expr {
        c[i].into() + c[CARRIES + i].into() * AB::Expr::from_u32(256) + c[2 * CARRIES + i].into() * AB::Expr::from_u32(65536)
            - AB::Expr::from_u32(OFFSET as u32)
    };
    for i in 0..=CARRIES {
        let mut e = AB::Expr::ZERO;
        for j in i.saturating_sub(LIMBS - 1)..=i.min(LIMBS - 1) {
            e += a[j].clone() * b[i - j].clone();
        }
        if i < LIMBS {
            e -= r[i].clone();
        }
        for j in i.saturating_sub(LIMBS - 1)..=i.min(Q_LIMBS - 1) {
            e -= q[j].into() * pl[i - j].clone();
        }
        if i > 0 {
            e += carry(i - 1);
        }
        if i < CARRIES {
            e -= carry(i) * AB::Expr::from_u32(256);
        }
        builder.assert_zero(e);
    }
    let mut sent: Vec<AB::Expr> = cols[..LIMBS + Q_LIMBS + 2 * CARRIES].iter().map(|&v| v.into()).collect();
    sent.extend(cols[LIMBS + Q_LIMBS + 2 * CARRIES..].iter().map(|&v| v.into() * AB::Expr::from_u32(8)));
    bytes::send(builder, &sent);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn moduli() {
        assert_eq!(P.big(), (BigUint::from(1u8) << 255u32) - BigUint::from(19u8));
        let l = (BigUint::from(1u8) << 252u32) + BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10).unwrap();
        assert_eq!(L.big(), l);
    }
}
