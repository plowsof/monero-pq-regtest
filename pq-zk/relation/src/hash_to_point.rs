//! Monero's hash_to_ec: Hp(P) = 8 · ge_fromfe_frombytes_vartime(Keccak256(P)).
//! A line for line port of crypto-ops.c, on field elements mod 2^255 - 19 from crypto-bigint (which SP1 patches
//! to its 256-bit modular multiplication precompile).

use crypto_bigint::modular::constant_mod::{Residue, ResidueParams};
use crypto_bigint::{impl_modulus, Encoding, U256};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};

impl_modulus!(Fp, U256, "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
type Fe = Residue<Fp, { U256::LIMBS }>;

fn fe(hex: &str) -> Fe {
    Fe::new(&U256::from_be_hex(hex))
}

/// fe_frombytes as ge_fromfe_frombytes_vartime does it: all 256 bits, as an integer mod p.
fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut v = U256::from_le_slice(s);
    let p = Fp::MODULUS;
    // v < 2^256 < 3p, so at most two subtractions
    for _ in 0..2 {
        let (d, borrow) = v.sbb(&p, crypto_bigint::Limb::ZERO);
        if borrow.0 == 0 {
            v = d;
        }
    }
    Fe::new(&v)
}

fn is_nonzero(a: &Fe) -> bool {
    a.retrieve() != U256::ZERO
}

fn is_negative(a: &Fe) -> bool {
    a.retrieve().to_le_bytes()[0] & 1 == 1
}

/// fe_divpowm1: (u / v)^((p + 3) / 8) = u · v^3 · (u · v^7)^((p - 5) / 8)
fn divpowm1(u: &Fe, v: &Fe) -> Fe {
    let v3 = v.square() * v;
    let uv7 = *u * v3.square() * v;
    // (p - 5) / 8 = 2^252 - 3
    let e = U256::ONE.shl_vartime(252).wrapping_sub(&U256::from_u8(3));
    *u * v3 * uv7.pow(&e)
}

pub fn ge_fromfe_frombytes_vartime(s: &[u8; 32]) -> EdwardsPoint {
    let ma2 = fe("7fffffffffffffffffffffffffffffffffffffffffffffffffffffc8db3de3c9");
    let ma = fe("7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff892e7");
    let fffb1 = fe("7e71fbefdad61b1720a9c53741fb19e3d19404a8b92a738d22a76975321c41ee");
    let fffb2 = fe("4d061e0a045a2cf691d451b7c0165fbe51de03460456f7dfd2de6483607c9ae0");
    let fffb3 = fe("674a110d14c208efb89546403f0da2ed4024ff4ea5964229581b7d8717302c66");
    let fffb4 = fe("1a43f3031067dbf926c0f4887ef7432eee46fc08a13f4a49853d1903b6b39186");
    let sqrtm1 = fe("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0");

    let u = fe_from_bytes(s);
    let v = u.square() + u.square(); // 2 * u^2
    let w = v + Fe::ONE; // w = 2 * u^2 + 1
    let x = w.square() + ma2 * v; // x = w^2 - 2 * A^2 * u^2
    let mut rx = divpowm1(&w, &x); // (w / x)^(m + 1)
    let mut x = rx.square() * x;
    let mut z = ma;
    let sign;

    let positive = if is_nonzero(&(w - x)) {
        if is_nonzero(&(w + x)) {
            false
        } else {
            rx = rx * fffb1;
            true
        }
    } else {
        rx = rx * fffb2;
        true
    };
    if positive {
        rx = rx * u; // u * sqrt(2 * A * (A + 2) * w / x)
        z = z * v; // -2 * A * u^2
        sign = false;
    } else {
        x = x * sqrtm1;
        if is_nonzero(&(w - x)) {
            rx = rx * fffb3;
        } else {
            rx = rx * fffb4;
        }
        // rx = sqrt(A * (A + 2) * w / x), z = -A
        sign = true;
    }
    if is_negative(&rx) != sign {
        rx = -rx;
    }
    let rz = z + w;
    let ry = z - w;
    let rx = rx * rz;

    // projective (X : Y : Z) to the compressed form, then to a dalek point
    let (zinv, _) = rz.invert();
    let ax = rx * zinv;
    let ay = ry * zinv;
    let mut bytes = ay.retrieve().to_le_bytes();
    if is_negative(&ax) {
        bytes[31] |= 0x80;
    }
    CompressedEdwardsY(bytes).decompress().expect("ge_fromfe_frombytes_vartime gives a point on the curve")
}

/// Hp(P) = 8 · ge_fromfe_frombytes_vartime(Keccak256(P)), as Monero's hash_to_ec.
pub fn hash_to_ec(p: &[u8; 32]) -> EdwardsPoint {
    let h = crate::keccak(&[p]);
    ge_fromfe_frombytes_vartime(&h).mul_by_cofactor()
}
