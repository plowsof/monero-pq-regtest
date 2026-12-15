//! Notes of a PQ transfer: what each output's owner needs to find and open it, laid out the way Jamtis and Carrot
//! share one key exchange across the outputs of a transaction.
//!
//! A transfer carries one ML-KEM-768 ciphertext, to its recipient, and 8 bytes per output. The first output's note is
//! `ciphertext || encrypted amount`; every other output's note is its encrypted amount alone. For output i, with a
//! secret s:
//!
//!   base = H("pq_out" || s || ciphertext || i), rho = H("pq_rho" || base), r = H("pq_r" || base),
//!   encrypted amount = amount XOR H("pq_amount" || base)[..8]
//!
//! An output to the recipient uses the ML-KEM shared key as s. An output the payer keeps (change) uses the payer's own
//! self key, so it needs no second ciphertext, and its 8 bytes look like any other output's. Each wallet tries both
//! secrets on every output and keeps those whose owner and amount commitments match: a commitment check stands in
//! for a MAC. The ciphertext is fresh for every transfer, so no two transfers derive the same outputs.
//!
//! One ciphertext serves every output to the same recipient; a transfer with outputs to several recipients would need
//! one ciphertext each. This wallet pays one recipient a transfer.

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, B32};
use pq_relation::keccak;
use pq_relation::transfer as tr;

pub const CT_LEN: usize = 1088;
pub const EK_LEN: usize = 1184;
pub const AMOUNT_LEN: usize = 8;
/// The note of a transfer's first output: the ciphertext and the encrypted amount.
pub const FIRST_LEN: usize = CT_LEN + AMOUNT_LEN;

/// Who an output is for, in the order the outputs are written.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum To {
    Recipient,
    Payer,
}

/// An output's secrets, from which its owner commitment and amount commitment are made.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Opened {
    pub rho: [u8; 32],
    pub amount: u64,
    pub randomness: [u8; 32],
}

fn base(s: &[u8; 32], ct: &[u8], i: usize) -> [u8; 32] {
    keccak(&[b"pq_out", s, ct, &(i as u32).to_le_bytes()])
}

fn derive(s: &[u8; 32], ct: &[u8], i: usize) -> ([u8; 32], [u8; 32], [u8; 8]) {
    let b = base(s, ct, i);
    (keccak(&[b"pq_rho", &b]), keccak(&[b"pq_r", &b]), keccak(&[b"pq_amount", &b])[..8].try_into().unwrap())
}

fn xor8(a: u64, pad: &[u8; 8]) -> [u8; 8] {
    let mut out = a.to_le_bytes();
    for (o, p) in out.iter_mut().zip(pad) {
        *o ^= p;
    }
    out
}

/// The notes of a transfer and each output's secrets, for outputs `outs` (who it is for, amount), in their final
/// order. `ek` is the recipient's ML-KEM-768 key, `self_key` the payer's, `coins` 32 fresh random bytes.
pub fn make(ek: &[u8], self_key: &[u8; 32], outs: &[(To, u64)], coins: [u8; 32]) -> Result<(Vec<Vec<u8>>, Vec<Opened>), String> {
    if outs.is_empty() {
        return Err("a transfer has at least one output".into());
    }
    let key: ml_kem::Key<EncapsulationKey> = ek.try_into().map_err(|_| "bad ML-KEM key")?;
    let ek = EncapsulationKey::new(&key).map_err(|_| "bad ML-KEM key")?;
    let (ct, shared) = ek.encapsulate_deterministic(&B32::from(coins));
    let shared: [u8; 32] = shared.as_slice().try_into().unwrap();
    let (mut notes, mut opened) = (Vec::new(), Vec::new());
    for (i, &(to, amount)) in outs.iter().enumerate() {
        let s = if to == To::Recipient { &shared } else { self_key };
        let (rho, randomness, pad) = derive(s, ct.as_slice(), i);
        let mut note = if i == 0 { ct.as_slice().to_vec() } else { Vec::new() };
        note.extend_from_slice(&xor8(amount, &pad));
        notes.push(note);
        opened.push(Opened { rho, amount, randomness });
    }
    Ok((notes, opened))
}

/// Does this note start a transfer (it carries the ciphertext)?
pub fn starts_transfer(note: &[u8]) -> bool {
    note.len() == FIRST_LEN
}

/// The outputs of one transfer that belong to the wallet with address key `apk`, ML-KEM key `dk` and self key
/// `self_key`: (position in the transfer, secrets). `outs` is each output's (note, owner commitment, amount commitment),
/// in order, the first note carrying the ciphertext.
pub fn scan(dk: &DecapsulationKey, self_key: &[u8; 32], apk: &[u8; 32], outs: &[(&[u8], [u8; 32], [u8; 32])]) -> Vec<(usize, Opened)> {
    let Some(first) = outs.first() else { return Vec::new() };
    if !starts_transfer(first.0) || outs[1..].iter().any(|o| o.0.len() != AMOUNT_LEN) {
        return Vec::new();
    }
    let ct_bytes = &first.0[..CT_LEN];
    let Ok(ct) = Ciphertext::try_from(ct_bytes) else { return Vec::new() };
    let shared: [u8; 32] = dk.decapsulate(&ct).as_slice().try_into().unwrap();
    let mut found = Vec::new();
    for (i, (note, owner, amount_c)) in outs.iter().enumerate() {
        let enc: [u8; 8] = note[note.len() - AMOUNT_LEN..].try_into().unwrap();
        for s in [&shared, self_key] {
            let (rho, randomness, pad) = derive(s, ct_bytes, i);
            let amount = u64::from_le_bytes(xor8(u64::from_le_bytes(enc), &pad));
            if tr::owner_commitment(apk, &rho) == *owner && tr::amount_commitment(amount, &randomness) == *amount_c {
                found.push((i, Opened { rho, amount, randomness }));
                break;
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{KeyExport, Seed};

    fn wallet(tag: &[u8]) -> (DecapsulationKey, Vec<u8>, [u8; 32], [u8; 32]) {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&keccak(&[b"d", tag]));
        seed[32..].copy_from_slice(&keccak(&[b"z", tag]));
        let dk = DecapsulationKey::from_seed(Seed::from(seed));
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        (dk, ek, keccak(&[b"self", tag]), tr::apk(&keccak(&[b"k", tag])))
    }

    fn chain(notes: &[Vec<u8>], opened: &[Opened], apks: &[[u8; 32]]) -> Vec<(Vec<u8>, [u8; 32], [u8; 32])> {
        notes
            .iter()
            .zip(opened)
            .zip(apks)
            .map(|((n, o), apk)| (n.clone(), tr::owner_commitment(apk, &o.rho), tr::amount_commitment(o.amount, &o.randomness)))
            .collect()
    }

    fn view(c: &[(Vec<u8>, [u8; 32], [u8; 32])]) -> Vec<(&[u8], [u8; 32], [u8; 32])> {
        c.iter().map(|(n, a, b)| (n.as_slice(), *a, *b)).collect()
    }

    #[test]
    fn recipient_and_payer_each_find_their_own_output() {
        let (adk, _, aself, aapk) = wallet(b"alice");
        let (bdk, bek, bself, bapk) = wallet(b"bob");
        let (notes, opened) = make(&bek, &aself, &[(To::Payer, 7), (To::Recipient, 40)], [9; 32]).unwrap();
        assert_eq!(notes[0].len(), FIRST_LEN);
        assert_eq!(notes[1].len(), AMOUNT_LEN);
        let c = chain(&notes, &opened, &[aapk, bapk]);
        assert_eq!(scan(&bdk, &bself, &bapk, &view(&c)), vec![(1, opened[1])]);
        assert_eq!(scan(&adk, &aself, &aapk, &view(&c)), vec![(0, opened[0])]);
        let (cdk, _, cself, capk) = wallet(b"carol");
        assert!(scan(&cdk, &cself, &capk, &view(&c)).is_empty());
    }

    #[test]
    fn a_changed_amount_or_ciphertext_is_not_accepted() {
        let (_, bek, _, bapk) = wallet(b"bob");
        let (bdk, _, bself, _) = wallet(b"bob");
        let (_, _, aself, aapk) = wallet(b"alice");
        let (notes, opened) = make(&bek, &aself, &[(To::Recipient, 40), (To::Payer, 7)], [3; 32]).unwrap();
        let mut c = chain(&notes, &opened, &[bapk, aapk]);
        c[0].0[CT_LEN] ^= 1;
        assert!(scan(&bdk, &bself, &bapk, &view(&c)).is_empty());
        let mut c = chain(&notes, &opened, &[bapk, aapk]);
        c[0].0[5] ^= 1;
        assert!(scan(&bdk, &bself, &bapk, &view(&c)).is_empty());
    }

    #[test]
    fn two_transfers_never_share_outputs() {
        let (_, bek, _, _) = wallet(b"bob");
        let (_, _, aself, _) = wallet(b"alice");
        let outs = [(To::Recipient, 40), (To::Payer, 7)];
        let (_, o1) = make(&bek, &aself, &outs, [1; 32]).unwrap();
        let (_, o2) = make(&bek, &aself, &outs, [2; 32]).unwrap();
        assert!(o1.iter().all(|a| o2.iter().all(|b| a.rho != b.rho)));
    }
}
