//! Poseidon2 over KoalaBear (p = 2^31 - 2^24 + 1), width 32, as Plonky3 defines it (p3-koala-bear 0.9.0), with no
//! dependencies, for the SP1 guest, the wallet and the tests. The daemon has the same in C++
//! (src/pq_migration/poseidon2.h); both are checked against Plonky3 in pq-zk/p3-transfer/tests.
//!
//! The PQ hashes of the transfer side: `H(tag; a, b, c)` = the first 12 elements of Poseidon2(a || b || c || tag),
//! where a and b are digests (12 elements) and c holds up to 7 more elements. A digest is 372 bits, so finding a
//! collision by brute force takes about 2^186 work: the permutation's 128-bit design is the limit, not the digest.
//! On the wire a digest is 48 bytes: 12 little-endian u32, each below p.

use crate::poseidon2_constants::{DIAG, P, RC_FINAL, RC_INITIAL, RC_INTERNAL};

pub const WIDTH: usize = 32;
pub const DIGEST: usize = 12;
pub const BYTES: usize = 4 * DIGEST;
pub type Digest = [u32; DIGEST];

pub const TAG_APK: u32 = 1;
pub const TAG_OWNER: u32 = 2;
pub const TAG_AMOUNT: u32 = 3;
pub const TAG_LEAF: u32 = 4;
pub const TAG_NODE: u32 = 5;
pub const TAG_KEY_IMAGE: u32 = 6;

#[inline]
fn add(a: u32, b: u32) -> u32 {
    let s = a as u64 + b as u64;
    (if s >= P as u64 { s - P as u64 } else { s }) as u32
}

#[inline]
fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % P as u64) as u32
}

#[inline]
fn cube(x: u32) -> u32 {
    mul(mul(x, x), x)
}

/// The 4x4 matrix of Poseidon2's external layer: [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]].
fn m4(x: &mut [u32]) {
    let (a, b, c, d) = (x[0], x[1], x[2], x[3]);
    let t01 = add(a, b);
    let t23 = add(c, d);
    let t0123 = add(t01, t23);
    let t01123 = add(t0123, b);
    let t01233 = add(t0123, d);
    x[3] = add(t01233, add(a, a));
    x[1] = add(t01123, add(c, c));
    x[0] = add(t01123, t01);
    x[2] = add(t01233, t23);
}

fn external_layer(s: &mut [u32; WIDTH]) {
    for chunk in s.chunks_exact_mut(4) {
        m4(chunk);
    }
    let mut sums = [0u32; 4];
    for (i, x) in s.iter().enumerate() {
        sums[i % 4] = add(sums[i % 4], *x);
    }
    for (i, x) in s.iter_mut().enumerate() {
        *x = add(*x, sums[i % 4]);
    }
}

fn internal_layer(s: &mut [u32; WIDTH]) {
    let sum = s.iter().fold(0u32, |acc, &x| add(acc, x));
    for (x, d) in s.iter_mut().zip(DIAG.iter()) {
        *x = add(sum, mul(*d, *x));
    }
}

/// The Poseidon2 permutation; every element must be below p.
pub fn permute(s: &mut [u32; WIDTH]) {
    external_layer(s);
    for rc in RC_INITIAL.iter() {
        for (x, c) in s.iter_mut().zip(rc.iter()) {
            *x = cube(add(*x, *c));
        }
        external_layer(s);
    }
    for &c in RC_INTERNAL.iter() {
        s[0] = cube(add(s[0], c));
        internal_layer(s);
    }
    for rc in RC_FINAL.iter() {
        for (x, c) in s.iter_mut().zip(rc.iter()) {
            *x = cube(add(*x, *c));
        }
        external_layer(s);
    }
}

pub fn hash(tag: u32, a: &Digest, b: &Digest, c: &[u32; 7]) -> Digest {
    let mut s = [0u32; WIDTH];
    s[..12].copy_from_slice(a);
    s[12..24].copy_from_slice(b);
    s[24..31].copy_from_slice(c);
    s[31] = tag;
    permute(&mut s);
    s[..12].try_into().unwrap()
}

const Z: Digest = [0; DIGEST];
const Z7: [u32; 7] = [0; 7];

/// The 64-bit amount as four 16-bit limbs.
pub fn limbs(amount: u64) -> [u32; 7] {
    let mut c = Z7;
    for (j, x) in c.iter_mut().take(4).enumerate() {
        *x = ((amount >> (16 * j)) & 0xffff) as u32;
    }
    c
}

/// The address key: from the prove-spend key kps and the generate-image key kgi (Jamtis's two spend-side keys).
pub fn apk(kps: &Digest, kgi: &Digest) -> Digest {
    hash(TAG_APK, kps, kgi, &Z7)
}
pub fn owner_commitment(apk: &Digest, rho: &Digest) -> Digest {
    hash(TAG_OWNER, apk, rho, &Z7)
}
pub fn amount_commitment(amount: u64, r: &Digest) -> Digest {
    hash(TAG_AMOUNT, r, &Z, &limbs(amount))
}
pub fn leaf(owner: &Digest, amount_c: &Digest) -> Digest {
    hash(TAG_LEAF, owner, amount_c, &Z7)
}
pub fn node(left: &Digest, right: &Digest) -> Digest {
    hash(TAG_NODE, left, right, &Z7)
}
/// One key image per output: the leaf (its owner and amount commitments) fixes the output, the generate-image key
/// kgi the owner. It does not depend on where the output sits in the tree, so a transaction can spend an output that
/// is not in the tree yet (chaining, pre-signed transactions). kgi alone makes key images, so a view-all wallet sees
/// spends; spending also needs kps. Two outputs with the same leaf would share a key image: wallets bind each
/// output's randomness to the transaction's input context, so a sender cannot repeat a leaf.
pub fn key_image(k: &Digest, leaf: &Digest) -> Digest {
    hash(TAG_KEY_IMAGE, k, leaf, &Z7)
}

/// 48 bytes on the wire to a digest: 12 little-endian u32, each below p (None otherwise).
pub fn from_bytes(b: &[u8; BYTES]) -> Option<Digest> {
    let mut d = Z;
    for (i, x) in d.iter_mut().enumerate() {
        *x = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
        if *x >= P {
            return None;
        }
    }
    Some(d)
}

pub fn to_bytes(d: &Digest) -> [u8; BYTES] {
    let mut b = [0u8; BYTES];
    for (i, x) in d.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    b
}

/// A digest from 48 random bytes (a spend key, rho, a blinding factor): each u32 reduced mod p. Almost uniform:
/// p is close to 2^31, so the bias of one element is below 2^-6, and a digest keeps about 371 bits.
pub fn from_random(b: &[u8; BYTES]) -> Digest {
    let mut d = Z;
    for (i, x) in d.iter_mut().enumerate() {
        *x = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()) % P;
    }
    d
}

/// The empty subtree of each height: zeros[0] is the empty leaf (all zero), zeros[h+1] = node(zeros[h], zeros[h]).
pub fn zero_hashes(depth: usize) -> Vec<Digest> {
    let mut z = vec![Z];
    for h in 0..depth {
        let n = node(&z[h], &z[h]);
        z.push(n);
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip() {
        let d: Digest = [1, 2, 3, P - 1, 0, 7, 8, 9, 10, 11, 12, 13];
        assert_eq!(from_bytes(&to_bytes(&d)), Some(d));
        let mut b = to_bytes(&d);
        b[12..16].copy_from_slice(&P.to_le_bytes());
        assert_eq!(from_bytes(&b), None, "not below p");
    }

    #[test]
    fn domains_differ() {
        let k: Digest = [5; DIGEST];
        assert_ne!(apk(&k, &k), key_image(&k, &k));
    }
}
