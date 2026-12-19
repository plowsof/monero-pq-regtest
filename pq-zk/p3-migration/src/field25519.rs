//! Multiplication modulo p = 2^255 - 19 inside a row, on 32 byte limbs (little-endian).
//!
//! For inputs a and b the prover gives r (32 bytes), q (33 bytes) and 63 carries, and the row checks, at each of
//! the 64 limb positions i,
//!
//! ```text
//! sum_{j+k=i} a_j b_k - r_i - sum_{j+k=i} q_j p_k + c_{i-1} - 256 c_i = 0,
//! ```
//!
//! with c_{-1} = c_63 = 0. Every term is below 2^24 in size, far below the KoalaBear modulus (about 2^31), so each
//! equation holds over the integers, and summed with weights 256^i they give a b = r + q p. r, q and the carries
//! (each stored as two bytes, offset by 2^15) go to the byte table. r is less than 2^256, not reduced below p:
//! `canonical` adds that check where a value must be the one encoding of its residue.

use num_bigint::BigUint;
use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;

use crate::bytes::{self, ByteCounts};

pub const LIMBS: usize = 32;
pub const Q_LIMBS: usize = 33;
pub const CARRIES: usize = 63;
/// Columns a multiplication owns: r, q, and the carries as low and high bytes.
pub const MUL_COLS: usize = LIMBS + Q_LIMBS + 2 * CARRIES;
const OFFSET: i64 = 1 << 15;

pub fn modulus() -> BigUint {
    (BigUint::from(1u8) << 255u32) - BigUint::from(19u8)
}

pub fn p_limbs() -> [u8; LIMBS] {
    let mut p = [0xffu8; LIMBS];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
}

pub fn to_limbs<const N: usize>(v: &BigUint) -> [u8; N] {
    let b = v.to_bytes_le();
    assert!(b.len() <= N, "value too big for {N} limbs");
    let mut out = [0u8; N];
    out[..b.len()].copy_from_slice(&b);
    out
}

/// The prover's columns for r = a b mod p, written into `out` (MUL_COLS long); records the bytes sent. Returns r.
pub fn mul_witness<F: Field>(a: &[u8; LIMBS], b: &[u8; LIMBS], out: &mut [F], counts: &mut ByteCounts) -> [u8; LIMBS] {
    let p = modulus();
    let prod = BigUint::from_bytes_le(a) * BigUint::from_bytes_le(b);
    let r: [u8; LIMBS] = to_limbs(&(&prod % &p));
    let q: [u8; Q_LIMBS] = to_limbs(&(&prod / &p));
    let pl = p_limbs();
    let mut carries = [0i64; CARRIES];
    let mut carry = 0i64;
    for i in 0..64usize {
        let mut s = carry;
        for j in i.saturating_sub(31)..=i.min(31) {
            s += a[j] as i64 * b[i - j] as i64;
        }
        if i < LIMBS {
            s -= r[i] as i64;
        }
        for j in i.saturating_sub(31)..=i.min(Q_LIMBS - 1) {
            s -= q[j] as i64 * pl[i - j] as i64;
        }
        if i < CARRIES {
            assert_eq!(s % 256, 0);
            carry = s / 256;
            assert!(carry.abs() < OFFSET);
            carries[i] = carry;
        } else {
            assert_eq!(s, 0);
        }
    }
    let mut sent = Vec::with_capacity(MUL_COLS);
    sent.extend_from_slice(&r);
    sent.extend_from_slice(&q);
    let (lo, hi): (Vec<u8>, Vec<u8>) = carries.iter().map(|c| { let v = (c + OFFSET) as u16; (v as u8, (v >> 8) as u8) }).unzip();
    sent.extend_from_slice(&lo);
    sent.extend_from_slice(&hi);
    for (o, v) in out.iter_mut().zip(&sent) {
        *o = F::from_u8(*v);
    }
    counts.add(&sent);
    r
}

/// The constraints for r = a b mod p, r being the first 32 of `cols` (MUL_COLS long). Returns r as expressions.
pub fn eval_mul<AB: AirBuilder + InteractionBuilder>(builder: &mut AB, a: &[AB::Expr], b: &[AB::Expr], cols: &[AB::Var]) -> Vec<AB::Expr> {
    assert_eq!(cols.len(), MUL_COLS);
    let r: Vec<AB::Expr> = cols[..LIMBS].iter().map(|&v| v.into()).collect();
    let q = &cols[LIMBS..LIMBS + Q_LIMBS];
    let lo = &cols[LIMBS + Q_LIMBS..LIMBS + Q_LIMBS + CARRIES];
    let hi = &cols[LIMBS + Q_LIMBS + CARRIES..];
    let pl = p_limbs();
    let carry = |i: usize| -> AB::Expr { lo[i].into() + hi[i].into() * AB::Expr::from_u32(256) - AB::Expr::from_u32(OFFSET as u32) };
    for i in 0..64usize {
        let mut e = AB::Expr::ZERO;
        for j in i.saturating_sub(31)..=i.min(31) {
            e += a[j].clone() * b[i - j].clone();
        }
        if i < LIMBS {
            e -= r[i].clone();
        }
        for j in i.saturating_sub(31)..=i.min(Q_LIMBS - 1) {
            e -= q[j].into() * AB::Expr::from_u8(pl[i - j]);
        }
        if i > 0 {
            e += carry(i - 1);
        }
        if i < CARRIES {
            e -= carry(i) * AB::Expr::from_u32(256);
        }
        builder.assert_zero(e);
    }
    let sent: Vec<AB::Expr> = cols.iter().map(|&v| v.into()).collect();
    bytes::send(builder, &sent);
    r
}
