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
/// The HMAC inner and outer states are hashed once; each later round is then exactly two SHA-256 compressions
/// (compress256, a precompile in SP1), with no allocation. Polyseed's 10,000 rounds are most of its proof.
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    use sha2::digest::generic_array::GenericArray;
    const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut key = [0u8; 64];
    if password.len() > 64 {
        key[..32].copy_from_slice(&Sha256::digest(password));
    } else {
        key[..password.len()].copy_from_slice(password);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let (mut inner, mut outer) = (IV, IV);
    sha2::compress256(&mut inner, &[GenericArray::clone_from_slice(&ipad)]);
    sha2::compress256(&mut outer, &[GenericArray::clone_from_slice(&opad)]);

    // round 1 over salt || INT(1), of any length
    let mut mac = Hmac::<Sha256>::new_from_slice(password).expect("HMAC takes any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    // rounds 2..: one padded block each for the inner and the outer hash (64 + 32 bytes = 768 bits)
    let mut block = GenericArray::clone_from_slice(&[0u8; 64]);
    block[32] = 0x80;
    block[62] = 0x03;
    for _ in 1..rounds {
        block[..32].copy_from_slice(&u);
        let mut s = inner;
        sha2::compress256(&mut s, core::slice::from_ref(&block));
        for (i, w) in s.iter().enumerate() {
            block[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        let mut s = outer;
        sha2::compress256(&mut s, core::slice::from_ref(&block));
        for (i, w) in s.iter().enumerate() {
            u[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

#[cfg(test)]
mod pbkdf2_tests {
    use super::*;

    #[test]
    fn matches_the_pbkdf2_crate() {
        for (pw_len, salt_len, rounds) in [(32, 32, 1), (32, 32, 2), (32, 32, 10000), (5, 0, 3), (64, 7, 50), (100, 40, 20)] {
            let pw: Vec<u8> = (0..pw_len).map(|i| i as u8 ^ 0xa5).collect();
            let salt: Vec<u8> = (0..salt_len).map(|i| i as u8).collect();
            let mut want = [0u8; 32];
            pbkdf2::pbkdf2::<Hmac<Sha256>>(&pw, &salt, rounds, &mut want).unwrap();
            assert_eq!(pbkdf2_hmac_sha256(&pw, &salt, rounds), want, "{pw_len} {salt_len} {rounds}");
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix C.1 of the Jamtis-383 draft (revision cc11a517): Alice's Polyseed mnemonic "light fringe purity catch
    /// select coffee phone space relax tackle arm rocket busy fat spoil wire" gives the master secret s_m. The seed
    /// bytes are the mnemonic's secret, then the salt polyseed_keygen builds (coin 0, encoded birthday 61, features 1:
    /// the jamtis flag), as tevador's polyseed library decodes them.
    #[test]
    fn polyseed_gives_the_jamtis_383_master_secret() {
        let seed = hex::decode(concat!(
            "5d2b92430d2d28ed06d4dd02ebb47c53749f3000000000000000000000000000",
            "504f4c5953454544206b657900ffffff000000003d0000000100000000000000"
        ))
        .unwrap();
        let sm = hex::decode("40be31feca534be6106d3bcdd3887337342c922a856d79909ce9ab92c923fc88").unwrap();
        assert_eq!(pbkdf2_hmac_sha256(&seed[..32], &seed[32..], 10000).to_vec(), sm);
        let (spend, _) = derive_keys(POLYSEED, &seed).unwrap();
        assert_eq!(spend, reduce(sm.try_into().unwrap()));
    }
}

