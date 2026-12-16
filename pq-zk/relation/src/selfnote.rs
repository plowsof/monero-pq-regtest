//! Notes for outputs a wallet pays to itself (migrations): no KEM is needed, because the payer is the owner.
//! The note is the legacy key image (public anyway) and the amount under a one-time pad; rho and the amount
//! randomness come from the wallet's self key k (a view secret, not the spend key) and that key image, so the wallet
//! finds and opens the output by hashing.
//!   rho = H48("pq_self_rho" || k || ki), r = H48("pq_self_r" || k || ki), note = ki || amount XOR H("pq_self_amount" || k || ki)[..8]
//! (H48: [crate::keccak48], 48 bytes like every PQ value; the legacy key image ki stays 32 bytes)
use crate::{keccak, keccak48, Pq};

pub const LEN: usize = 40;

pub fn rho(k: &[u8; 32], ki: &[u8; 32]) -> Pq {
    keccak48(&[b"pq_self_rho", k, ki])
}

pub fn randomness(k: &[u8; 32], ki: &[u8; 32]) -> Pq {
    keccak48(&[b"pq_self_r", k, ki])
}

fn pad(k: &[u8; 32], ki: &[u8; 32]) -> [u8; 8] {
    keccak(&[b"pq_self_amount", k, ki])[..8].try_into().unwrap()
}

pub fn make(k: &[u8; 32], ki: &[u8; 32], amount: u64) -> Vec<u8> {
    let p = pad(k, ki);
    let mut note = ki.to_vec();
    note.extend(amount.to_le_bytes().iter().zip(p.iter()).map(|(a, b)| a ^ b));
    note
}

/// The key image and amount of a self-note, if it has the self-note shape. The caller checks the commitments.
pub fn open(k: &[u8; 32], note: &[u8]) -> Option<([u8; 32], u64)> {
    if note.len() != LEN {
        return None;
    }
    let ki: [u8; 32] = note[..32].try_into().ok()?;
    let p = pad(k, &ki);
    let mut a = [0u8; 8];
    for i in 0..8 {
        a[i] = note[32 + i] ^ p[i];
    }
    Some((ki, u64::from_le_bytes(a)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BatchPublic, PublicValues};

    #[test]
    fn self_note_round_trip() {
        let (k, ki) = ([7u8; 32], [9u8; 32]);
        let note = make(&k, &ki, 123_456_789);
        assert_eq!(note.len(), LEN);
        assert_eq!(open(&k, &note), Some((ki, 123_456_789)));
        // another spend key reads a different amount
        assert_ne!(open(&[8u8; 32], &note).map(|x| x.1), Some(123_456_789));
        assert_ne!(rho(&k, &ki), rho(&k, &[10u8; 32]));
    }

    #[test]
    fn batch_public_round_trip() {
        let item = |b: u8| PublicValues {
            legacy_root: [1; 32],
            statement_key_image: [b; 32],
            pq_owner_commitment: [b + 1; 48],
            pq_amount_commitment: [b + 2; 48],
            path: 2,
        };
        let p = BatchPublic { legacy_root: [1; 32], notes_hash: [5; 48], items: vec![item(10), item(20)] };
        assert_eq!(BatchPublic::from_bytes(&p.to_bytes()), Some(p.clone()));
        assert_eq!(BatchPublic::from_bytes(&p.to_bytes()[..100]), None);
    }

    #[test]
    fn aggregate_round_trip() {
        use crate::{aggregate_relation, Aggregate, GuestPublic};
        let item = PublicValues {
            legacy_root: [1; 32],
            statement_key_image: [2; 32],
            pq_owner_commitment: [3; 48],
            pq_amount_commitment: [4; 48],
            path: 1,
        };
        let one = GuestPublic::Migration(item).to_bytes();
        let a = Aggregate { vk: [7, 8, 9, 10, 11, 12, 13, 14], items: vec![one.clone(), one] };
        let p = GuestPublic::Aggregate(a.clone());
        assert_eq!(GuestPublic::from_bytes(&p.to_bytes()), Some(p.clone()));
        assert!(aggregate_relation(&a).is_ok());
        let bytes = p.to_bytes();
        assert_eq!(GuestPublic::from_bytes(&bytes[..bytes.len() - 1]), None);
        let nested = Aggregate { vk: a.vk, items: vec![p.to_bytes()] };
        assert!(aggregate_relation(&nested).is_err());
        assert!(aggregate_relation(&Aggregate { vk: a.vk, items: vec![] }).is_err());
        assert!(aggregate_relation(&Aggregate { vk: a.vk, items: vec![vec![9, 9]] }).is_err());
    }
}
