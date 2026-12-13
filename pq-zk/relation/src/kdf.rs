//! Equation 8: the keys from seed_derived_bytes, for every scheme of the spec, as pq_hf16_monero.cpp checks them.
//! The scheme numbers are those of `KeyDerivationScheme` in pq_hf16.hpp.

use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

pub const WALLET2_ELECTRUM: u8 = 0;
pub const LEDGER: u8 = 1;
pub const MYMONERO: u8 = 2;
pub const TREZOR: u8 = 3;
pub const POLYSEED: u8 = 4;
pub const WALLET2_ELECTRUM_HASHED: u8 = 5;
pub const CAKE: u8 = 6;

pub fn scheme_name(scheme: u8) -> &'static str {
    match scheme {
        WALLET2_ELECTRUM => "wallet2_electrum",
        LEDGER => "ledger",
        MYMONERO => "mymonero",
        TREZOR => "trezor",
        POLYSEED => "polyseed",
        WALLET2_ELECTRUM_HASHED => "wallet2_electrum_hashed",
        CAKE => "cake",
        _ => "unknown",
    }
}

pub fn scheme_from_name(name: &str) -> Option<u8> {
    (0..=CAKE).find(|s| scheme_name(*s) == name)
}

/// The length of seed_derived_bytes each scheme takes.
pub fn seed_len(scheme: u8) -> Option<usize> {
    match scheme {
        WALLET2_ELECTRUM | LEDGER | WALLET2_ELECTRUM_HASHED => Some(32),
        MYMONERO => Some(16),
        TREZOR => Some(192),
        POLYSEED | CAKE => Some(64),
        _ => None,
    }
}

fn hs(data: &[u8]) -> [u8; 32] {
    Scalar::from_bytes_mod_order(crate::keccak(&[data])).to_bytes()
}

fn reduce(b: [u8; 32]) -> [u8; 32] {
    Scalar::from_bytes_mod_order(b).to_bytes()
}

/// PBKDF2-HMAC-SHA256, one 32-byte block, as pbkdf2_hmac_sha256 in pq_hf16_monero.cpp.
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(password, salt, rounds, &mut out).expect("HMAC takes any key length");
    out
}

/// 8g.1: k = first 32 bytes of HMAC-SHA512(c_par, compressed(k_par · G) || 00000000) + k_par mod n, on secp256k1.
/// Returns the big-endian bytes of k, as libsecp256k1 gives them; None where libsecp256k1 fails.
#[allow(deprecated)]
fn cake_child_key(k_par: &[u8], c_par: &[u8]) -> Option<[u8; 32]> {
    use k256::elliptic_curve::ops::Reduce;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::elliptic_curve::PrimeField;
    use k256::{FieldBytes, Scalar as K, SecretKey, U256};

    let parent = SecretKey::from_slice(k_par).ok()?;
    let mut message = [0u8; 37];
    message[..33].copy_from_slice(parent.public_key().to_encoded_point(true).as_bytes());
    let mut mac = Hmac::<Sha512>::new_from_slice(c_par).ok()?;
    mac.update(&message);
    let mac = mac.finalize().into_bytes();
    // secp256k1_ec_seckey_tweak_add: the tweak must be below n, and the sum must not be zero
    let tweak: Option<K> = K::from_repr(*FieldBytes::from_slice(&mac[..32])).into();
    let sum = <K as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(k_par)) + tweak?;
    if bool::from(sum.is_zero()) {
        return None;
    }
    Some(sum.to_bytes().into())
}

/// (sk_spend, sk_view) from seed_derived_bytes. None if the scheme is unknown, or wallet2_electrum (path 3 refuses
/// it), or the bytes have the wrong length or are invalid for the scheme.
pub fn derive_keys(scheme: u8, seed: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if seed_len(scheme)? != seed.len() {
        return None;
    }
    let spend = match scheme {
        // 8b, 8f: sk_spend = reduce(Keccak256(seed_derived_bytes))
        LEDGER | WALLET2_ELECTRUM_HASHED => hs(seed),
        // 8c: sk_spend = reduce(Keccak256(seed_derived_bytes)), 16 bytes; sk_view = reduce(Keccak256(Keccak256(seed)))
        MYMONERO => {
            let view = hs(&crate::keccak(&[seed]));
            return Some((hs(seed), view));
        }
        // 8d: sk_spend = reduce(first 32 bytes of SHA512(seed_derived_bytes)), 192 bytes
        TREZOR => {
            let h = Sha512::digest(seed);
            reduce(h[..32].try_into().unwrap())
        }
        // 8e: sk_spend = reduce(PBKDF2-HMAC-SHA256(p, salt, 10000)), seed = p || salt
        POLYSEED => reduce(pbkdf2_hmac_sha256(&seed[..32], &seed[32..], 10000)),
        // 8g: sk_spend = reduce(k), the big-endian bytes of k read as little-endian
        CAKE => reduce(cake_child_key(&seed[..32], &seed[32..])?),
        _ => return None,
    };
    // 8b.2, 8d.2, 8e.2, 8f.2, 8g.2: sk_view = reduce(Keccak256(sk_spend))
    Some((spend, hs(&spend)))
}
