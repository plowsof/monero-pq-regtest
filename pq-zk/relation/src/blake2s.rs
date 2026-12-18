//! BLAKE2s-256, with no dependencies, for the SP1 guest, the wallet and the tests: the one hash of the PQ side, inside
//! the proofs and out. The daemon has the same in C++ (src/pq_migration/blake2s.h); both are checked against the
//! `blake2` crate.
//!
//! `H(tag; a, b, c)` is one BLAKE2s-256 hash of the 64-byte message `a || b` (two 32-byte digests), unkeyed, with
//! salt (tag, c0) and personalization (c1, c2): standard BLAKE2s parameters, one compression. A digest is 256 bits,
//! so a collision takes about 2^128 work. On the wire a digest is 32 bytes: 8 little-endian u32.

pub const DIGEST: usize = 8;
pub const BYTES: usize = 4 * DIGEST;
pub type Digest = [u32; DIGEST];

pub const TAG_APK: u32 = 1;
pub const TAG_OWNER: u32 = 2;
pub const TAG_AMOUNT: u32 = 3;
pub const TAG_LEAF: u32 = 4;
pub const TAG_NODE: u32 = 5;
pub const TAG_KEY_IMAGE: u32 = 6;

const IV: [u32; 8] = [0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A, 0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19];
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
/// BLAKE2s parameter word 0: 32-byte digest, no key, fanout 1, depth 1.
const PARAM0: u32 = 0x0101_0020;

/// The BLAKE2s compression of one last 64-byte block m, from chaining value h.
pub fn compress(m: &[u32; 16], h: &[u32; 8]) -> Digest {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= 64; // t0: 64 bytes
    v[14] ^= u32::MAX; // f0: last block
    let g = |v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    };
    for s in SIGMA.iter() {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    core::array::from_fn(|i| h[i] ^ v[i] ^ v[i + 8])
}

/// The chaining value of `H(tag; ., ., c)`: IV xor the parameter block with salt (tag, c0), personalization (c1, c2).
pub fn chain(tag: u32, c: [u32; 3]) -> Digest {
    let mut h = IV;
    h[0] ^= PARAM0;
    h[4] ^= tag;
    h[5] ^= c[0];
    h[6] ^= c[1];
    h[7] ^= c[2];
    h
}

/// The message block `a || b`.
pub fn block(a: &Digest, b: &Digest) -> [u32; 16] {
    core::array::from_fn(|i| if i < 8 { a[i] } else { b[i - 8] })
}

/// `H(tag; a, b, c)`.
pub fn hash(tag: u32, a: &Digest, b: &Digest, c: [u32; 3]) -> Digest {
    compress(&block(a, b), &chain(tag, c))
}

const Z: Digest = [0; DIGEST];

/// A 64-bit amount as the c words of its commitment: two 32-bit words, range-checked by the hash itself.
pub fn amount_words(a: u64) -> [u32; 3] {
    [a as u32, (a >> 32) as u32, 0]
}

/// The address key: from the prove-spend key kps and the generate-image key kgi (Jamtis's two spend-side keys).
pub fn apk(kps: &Digest, kgi: &Digest) -> Digest {
    hash(TAG_APK, kps, kgi, [0; 3])
}
pub fn owner_commitment(apk: &Digest, rho: &Digest) -> Digest {
    hash(TAG_OWNER, apk, rho, [0; 3])
}
pub fn amount_commitment(amount: u64, r: &Digest) -> Digest {
    hash(TAG_AMOUNT, r, &Z, amount_words(amount))
}
pub fn leaf(owner: &Digest, amount_c: &Digest) -> Digest {
    hash(TAG_LEAF, owner, amount_c, [0; 3])
}
pub fn node(left: &Digest, right: &Digest) -> Digest {
    hash(TAG_NODE, left, right, [0; 3])
}
/// One key image per output: the leaf (its owner and amount commitments) fixes the output, the generate-image key
/// kgi the owner. It does not depend on where the output sits in the tree, so a transaction can spend an output that
/// is not in the tree yet (chaining, pre-signed transactions). kgi alone makes key images, so a view-all wallet sees
/// spends; spending also needs kps. Two outputs with the same leaf would share a key image: wallets bind each
/// output's randomness to the transaction's input context, so a sender cannot repeat a leaf.
pub fn key_image(k: &Digest, leaf: &Digest) -> Digest {
    hash(TAG_KEY_IMAGE, k, leaf, [0; 3])
}

/// 32 bytes on the wire to a digest: 8 little-endian u32. Every 32 bytes are a digest.
pub fn from_bytes(b: &[u8; BYTES]) -> Digest {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

pub fn to_bytes(d: &Digest) -> [u8; BYTES] {
    let mut b = [0u8; BYTES];
    for (i, x) in d.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    b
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

    /// The `blake2` crate's BLAKE2s-256 of a || b, with salt (tag, c0) and personalization (c1, c2).
    fn reference(tag: u32, a: &Digest, b: &Digest, c: [u32; 3]) -> [u8; 32] {
        use blake2::digest::core_api::{Buffer, UpdateCore, VariableOutputCore};
        let msg: Vec<u8> = a.iter().chain(b.iter()).flat_map(|w| w.to_le_bytes()).collect();
        let salt: Vec<u8> = [tag, c[0]].iter().flat_map(|w| w.to_le_bytes()).collect();
        let pers: Vec<u8> = [c[1], c[2]].iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut h = blake2::Blake2sVarCore::new_with_params(&salt, &pers, 0, 32);
        let mut buf = Buffer::<blake2::Blake2sVarCore>::default();
        buf.digest_blocks(&msg, |blocks| h.update_blocks(blocks));
        let mut out = Default::default();
        h.finalize_variable_core(&mut buf, &mut out);
        out[..32].try_into().unwrap()
    }

    #[test]
    fn matches_blake2s_with_salt_and_personalization() {
        let a: Digest = core::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
        let b: Digest = core::array::from_fn(|i| !(i as u32) ^ 0x1234_5678);
        for (tag, c) in [(TAG_NODE, [0; 3]), (TAG_AMOUNT, amount_words(u64::MAX - 5)), (7, [1, 2, 3])] {
            assert_eq!(to_bytes(&hash(tag, &a, &b, c)), reference(tag, &a, &b, c));
        }
    }

    #[test]
    fn bytes_round_trip() {
        let d: Digest = [1, 2, 3, u32::MAX, 0, 7, 8, 9];
        assert_eq!(from_bytes(&to_bytes(&d)), d);
    }

    #[test]
    fn domains_differ() {
        let k: Digest = [5; DIGEST];
        assert_ne!(apk(&k, &k), key_image(&k, &k));
    }

    /// The vectors of the daemon's self test (src/pq_migration/blake2s.h): cargo test -p pq-relation -- --ignored --nocapture
    #[test]
    #[ignore]
    fn print_vectors_for_cpp() {
        let hex = |d: &Digest| d.iter().map(|x| format!("0x{x:08x}")).collect::<Vec<_>>().join(", ");
        let z = zero_hashes(32);
        println!("zero32 {}", hex(&z[32]));
        println!("leaf {}", hex(&leaf(&[1; 8], &[2; 8])));
        println!("amount {}", hex(&amount_commitment(5_000_000_000_000, &[3; 8])));
        println!("key_image {}", hex(&key_image(&[4; 8], &[5; 8])));
    }
}
