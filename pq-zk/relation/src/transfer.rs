//! The post-quantum payment: spending PQ outputs (from migrations or earlier transfers) into new PQ outputs.
//!
//! Only hashes, so a quantum computer gains nothing over a classical one but Grover's square root. The hash is
//! Poseidon2 over KoalaBear ([crate::poseidon2]), the one a dedicated STARK proves cheaply. Every value is 48 bytes:
//! 12 little-endian u32, each taken mod p (the hash's outputs are already below p).
//!
//! - prove-spend key `kps` and generate-image key `kgi` (48 bytes each, private); address key `apk = H(APK; kps, kgi)`
//! - owner commitment of an output: `H(OWNER; apk, rho)`, `rho` random per output, so outputs to the same address do
//!   not look alike
//! - amount commitment: `H(AMOUNT; r, amount as 4 x 16 bits)`, equation 11 of the migration
//! - output tree leaf: `H(LEAF; owner commitment, amount commitment)`, Merkle tree of depth 32 with nodes
//!   `H(NODE; left, right)` and empty leaves of zero
//! - PQ key image: `H(KEY_IMAGE; kgi, leaf index)`: one per output (the index is fixed by the Merkle path, `kgi` by
//!   `apk`), and without `kgi` it cannot be linked to its output
//!
//! The proof shows, for public (root, key images, new outputs, fee, notes hash): every input is a leaf of the tree
//! with that root, owned by its `k`, with that key image; and the amounts in equal the amounts out plus the fee.

use serde::{Deserialize, Serialize};

use crate::poseidon2 as p2;
pub use crate::pqbytes::Pq;
use crate::pqbytes;
use crate::{keccak48, MERKLE_DEPTH};

pub const MAX_INPUTS: usize = 16;
pub const MAX_OUTPUTS: usize = 16;

fn d(b: &Pq) -> p2::Digest {
    p2::from_random(b)
}

pub fn apk(kps: &Pq, kgi: &Pq) -> Pq {
    p2::to_bytes(&p2::apk(&d(kps), &d(kgi)))
}

pub fn owner_commitment(apk: &Pq, rho: &Pq) -> Pq {
    p2::to_bytes(&p2::owner_commitment(&d(apk), &d(rho)))
}

pub fn amount_commitment(a: u64, r: &Pq) -> Pq {
    p2::to_bytes(&p2::amount_commitment(a, &d(r)))
}

pub fn pq_leaf(owner_commitment: &Pq, amount_commitment: &Pq) -> Pq {
    p2::to_bytes(&p2::leaf(&d(owner_commitment), &d(amount_commitment)))
}

/// The key image of the output with this leaf, for generate-image key k.
pub fn key_image(k: &Pq, leaf: &Pq) -> Pq {
    p2::to_bytes(&p2::key_image(&d(k), &d(leaf)))
}

fn node(a: &Pq, b: &Pq) -> Pq {
    p2::to_bytes(&p2::node(&d(a), &d(b)))
}

/// The empty subtree of each height of the PQ output tree.
pub fn zero_hashes() -> Vec<Pq> {
    p2::zero_hashes(MERKLE_DEPTH).iter().map(p2::to_bytes).collect()
}

/// The root of the PQ output tree from a leaf and its path (None if the index or the path does not fit the depth).
pub fn merkle_root_from_path(leaf: Pq, index: u64, path: &[Pq]) -> Option<Pq> {
    if path.len() != MERKLE_DEPTH || index >= (1u64 << MERKLE_DEPTH) {
        return None;
    }
    let mut cur = leaf;
    for (level, sibling) in path.iter().enumerate() {
        cur = if (index >> level) & 1 == 0 { node(&cur, sibling) } else { node(sibling, &cur) };
    }
    Some(cur)
}

/// What the proof commits to for the encrypted notes: Keccak("pq_notes" || for each output: len LE8 || note),
/// extended to 48 bytes.
pub fn notes_hash(notes: &[Vec<u8>]) -> Pq {
    let mut parts: Vec<Vec<u8>> = vec![b"pq_notes".to_vec()];
    for n in notes {
        parts.push((n.len() as u64).to_le_bytes().to_vec());
        parts.push(n.clone());
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    keccak48(&refs)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SpentOutput {
    /// kps, the prove-spend key
    #[serde(with = "pqbytes")]
    pub spend_key: Pq,
    /// kgi, the generate-image key
    #[serde(with = "pqbytes")]
    pub image_key: Pq,
    #[serde(with = "pqbytes")]
    pub rho: Pq,
    pub amount: u64,
    #[serde(with = "pqbytes")]
    pub randomness: Pq,
    pub leaf_index: u64,
    #[serde(with = "pqbytes::vec")]
    pub merkle_path: Vec<Pq>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewOutput {
    #[serde(with = "pqbytes")]
    pub owner_commitment: Pq,
    pub amount: u64,
    #[serde(with = "pqbytes")]
    pub randomness: Pq,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Transfer {
    #[serde(with = "pqbytes")]
    pub pq_root: Pq,
    pub inputs: Vec<SpentOutput>,
    pub outputs: Vec<NewOutput>,
    pub fee: u64,
    #[serde(with = "pqbytes")]
    pub notes_hash: Pq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferPublic {
    pub pq_root: Pq,
    pub fee: u64,
    pub notes_hash: Pq,
    pub key_images: Vec<Pq>,
    /// (owner commitment, amount commitment)
    pub outputs: Vec<(Pq, Pq)>,
}

impl TransferPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.pq_root);
        b.extend_from_slice(&self.fee.to_le_bytes());
        b.extend_from_slice(&self.notes_hash);
        b.push(self.key_images.len() as u8);
        for k in &self.key_images {
            b.extend_from_slice(k);
        }
        b.push(self.outputs.len() as u8);
        for (o, a) in &self.outputs {
            b.extend_from_slice(o);
            b.extend_from_slice(a);
        }
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(pos..pos + n)?;
            pos += n;
            Some(s)
        };
        let pq_root: Pq = take(p2::BYTES)?.try_into().ok()?;
        let fee = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let notes_hash: Pq = take(p2::BYTES)?.try_into().ok()?;
        let n_in = take(1)?[0] as usize;
        let mut key_images = Vec::new();
        for _ in 0..n_in {
            key_images.push(take(p2::BYTES)?.try_into().ok()?);
        }
        let n_out = take(1)?[0] as usize;
        let mut outputs = Vec::new();
        for _ in 0..n_out {
            let o: Pq = take(p2::BYTES)?.try_into().ok()?;
            let a: Pq = take(p2::BYTES)?.try_into().ok()?;
            outputs.push((o, a));
        }
        if pos != b.len() {
            return None;
        }
        Some(TransferPublic { pq_root, fee, notes_hash, key_images, outputs })
    }
}

pub fn transfer_relation(t: &Transfer) -> Result<TransferPublic, &'static str> {
    if t.inputs.is_empty() || t.inputs.len() > MAX_INPUTS {
        return Err("1 to 16 inputs");
    }
    if t.outputs.is_empty() || t.outputs.len() > MAX_OUTPUTS {
        return Err("1 to 16 outputs");
    }
    let mut amount_in: u128 = 0;
    let mut key_images = Vec::with_capacity(t.inputs.len());
    for input in &t.inputs {
        if input.merkle_path.len() != MERKLE_DEPTH {
            return Err("Merkle path of the wrong depth");
        }
        // ownership: the output's owner commitment opens to this spend key
        let owner = owner_commitment(&apk(&input.spend_key, &input.image_key), &input.rho);
        // amount: the output's amount commitment opens to this amount
        let amount_c = amount_commitment(input.amount, &input.randomness);
        // membership: the output is a leaf of the PQ output tree with the public root
        let leaf = pq_leaf(&owner, &amount_c);
        let root = merkle_root_from_path(leaf, input.leaf_index, &input.merkle_path)
            .ok_or("leaf index out of range")?;
        if root != t.pq_root {
            return Err("membership: the output is not in the PQ output tree");
        }
        let ki = key_image(&input.image_key, &leaf);
        if key_images.contains(&ki) {
            return Err("the same output twice");
        }
        key_images.push(ki);
        amount_in += input.amount as u128;
    }
    let mut amount_out: u128 = t.fee as u128;
    let mut outputs = Vec::with_capacity(t.outputs.len());
    for o in &t.outputs {
        amount_out += o.amount as u128;
        outputs.push((o.owner_commitment, amount_commitment(o.amount, &o.randomness)));
    }
    if amount_in != amount_out {
        return Err("amounts in do not equal amounts out plus the fee");
    }
    Ok(TransferPublic { pq_root: t.pq_root, fee: t.fee, notes_hash: t.notes_hash, key_images, outputs })
}

/// The Merkle path of leaf `index` among `leaves` (zero leaves after the last), as the daemon builds its tree.
pub fn merkle_path(leaves: &[Pq], mut index: u64) -> Vec<Pq> {
    let zeros = zero_hashes();
    let mut path = Vec::with_capacity(MERKLE_DEPTH);
    let mut level: Vec<Pq> = leaves.to_vec();
    for h in 0..MERKLE_DEPTH {
        let sibling = (index ^ 1) as usize;
        path.push(if sibling < level.len() { level[sibling] } else { zeros[h] });
        let mut up = Vec::with_capacity(level.len().div_ceil(2));
        for i in 0..level.len().div_ceil(2) {
            let right = if 2 * i + 1 < level.len() { level[2 * i + 1] } else { zeros[h] };
            up.push(node(&level[2 * i], &right));
        }
        level = up;
        index >>= 1;
    }
    path
}

pub fn merkle_root(leaves: &[Pq]) -> Pq {
    if leaves.is_empty() {
        return zero_hashes()[MERKLE_DEPTH];
    }
    merkle_root_from_path(leaves[0], 0, &merkle_path(leaves, 0)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kgi(k: Pq) -> Pq {
        k.map(|b| b ^ 0x55)
    }

    fn note(k: Pq, rho: u8, amount: u64, r: u8) -> (Pq, Pq) {
        (owner_commitment(&apk(&k, &kgi(k)), &[rho; 48]), amount_commitment(amount, &[r; 48]))
    }

    fn setup() -> (Vec<Pq>, Transfer) {
        let (alice, bob) = ([1u8; 48], [2u8; 48]);
        let outs = [note([9u8; 48], 1, 7, 1), note(alice, 2, 5_000, 2), note(bob, 3, 1, 3), note(alice, 4, 3_000, 4)];
        let leaves: Vec<Pq> = outs.iter().map(|(o, a)| pq_leaf(o, a)).collect();
        let input = |rho: u8, amount: u64, r: u8, i: u64| SpentOutput {
            spend_key: alice,
            image_key: kgi(alice),
            rho: [rho; 48],
            amount,
            randomness: [r; 48],
            leaf_index: i,
            merkle_path: merkle_path(&leaves, i),
        };
        let t = Transfer {
            pq_root: merkle_root(&leaves),
            inputs: vec![input(2, 5_000, 2, 1), input(4, 3_000, 4, 3)],
            outputs: vec![
                NewOutput { owner_commitment: owner_commitment(&apk(&bob, &kgi(bob)), &[7; 48]), amount: 6_000, randomness: [8; 48] },
                NewOutput { owner_commitment: owner_commitment(&apk(&alice, &kgi(alice)), &[9; 48]), amount: 1_990, randomness: [10; 48] },
            ],
            fee: 10,
            notes_hash: notes_hash(&[vec![1, 2], vec![3]]),
        };
        (leaves, t)
    }

    #[test]
    fn valid_transfer() {
        let (leaves, t) = setup();
        let p = transfer_relation(&t).unwrap();
        assert_eq!(p.key_images, vec![key_image(&kgi([1u8; 48]), &leaves[1]), key_image(&kgi([1u8; 48]), &leaves[3])]);
        assert_eq!(TransferPublic::from_bytes(&p.to_bytes()).unwrap(), p);
    }

    #[test]
    fn refused() {
        let (leaves, t) = setup();
        let mut x = t.clone();
        x.outputs[0].amount += 1;
        assert!(transfer_relation(&x).is_err(), "more out than in");
        let mut x = t.clone();
        x.fee = 0;
        assert!(transfer_relation(&x).is_err(), "less out than in");
        let mut x = t.clone();
        x.inputs[0].spend_key = [2u8; 48];
        assert!(transfer_relation(&x).is_err(), "someone else's output");
        let mut x = t.clone();
        x.inputs[0].image_key = kgi([2u8; 48]);
        assert!(transfer_relation(&x).is_err(), "another image key: another owner, so no fresh key images");
        let mut x = t.clone();
        x.inputs[0].amount = 6_000;
        x.outputs[0].amount = 7_000;
        assert!(transfer_relation(&x).is_err(), "a different amount for a committed output");
        let mut x = t.clone();
        x.inputs[1] = x.inputs[0].clone();
        x.outputs[0].amount = 8_000;
        x.outputs[1].amount = 1_990;
        assert!(transfer_relation(&x).is_err(), "the same output twice");
        let mut x = t.clone();
        x.pq_root = merkle_root(&leaves[..3]);
        assert!(transfer_relation(&x).is_err(), "a root without the output");
        let mut x = t.clone();
        x.inputs[0].leaf_index = 0;
        assert!(transfer_relation(&x).is_err(), "another leaf index (another key image)");
    }

    #[test]
    fn root_matches_frontier_of_daemon() {
        // the empty tree and a one-leaf tree, as the daemon's frontier computes them
        let z = zero_hashes();
        assert_eq!(merkle_root(&[]), z[MERKLE_DEPTH]);
        let leaf = [5u8; 48];
        let mut cur = leaf;
        for h in 0..MERKLE_DEPTH {
            cur = node(&cur, &z[h]);
        }
        assert_eq!(merkle_root(&[leaf]), cur);
    }
}
