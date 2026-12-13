//! Monero addresses (regtest uses the mainnet format), Monero base58.

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;

const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn encode_block(block: &[u8], out: &mut Vec<u8>) {
    let mut num: u128 = 0;
    for &b in block {
        num = (num << 8) | b as u128;
    }
    let size = ENCODED_BLOCK_SIZES[block.len()];
    let mut chars = vec![ALPHABET[0]; size];
    for i in (0..size).rev() {
        chars[i] = ALPHABET[(num % 58) as usize];
        num /= 58;
    }
    out.extend_from_slice(&chars);
}

pub fn base58(data: &[u8]) -> String {
    let mut out = Vec::new();
    for block in data.chunks(8) {
        encode_block(block, &mut out);
    }
    String::from_utf8(out).unwrap()
}

/// The standard address of (sk_spend, sk_view), mainnet prefix 18.
pub fn address(spend: &[u8; 32], view: &[u8; 32]) -> String {
    let s = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(*spend)).compress().to_bytes();
    let v = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(*view)).compress().to_bytes();
    let mut data = vec![18u8];
    data.extend_from_slice(&s);
    data.extend_from_slice(&v);
    let check = crate::keccak(&[&data]);
    data.extend_from_slice(&check[..4]);
    base58(&data)
}
