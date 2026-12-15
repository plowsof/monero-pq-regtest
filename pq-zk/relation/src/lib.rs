//! The hf16_pq migration relation, for proving inside SP1.
//!
//! The equations are those of `src/pq_migration/pq_hf16_monero.cpp` and `MigrationProof::relation`, with one change:
//! equation 1 (membership) is a Merkle path to a public root of all legacy outputs, so the proof does not say which
//! output is migrated. Every secret stays in the witness; only `PublicValues` leave the proof.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

mod hash_to_point;
pub mod kdf;
pub mod address;
pub mod transfer;
pub mod selfnote;
pub mod poseidon2;
pub mod pqbytes;
pub use pqbytes::Pq;
use poseidon2::BYTES as PQ;
mod poseidon2_constants;
pub use hash_to_point::hash_to_ec;

#[cfg(feature = "json")]
pub mod json;

pub const MERKLE_DEPTH: usize = 32;

pub const PATH_SPEND_KEY: u8 = 0;
pub const PATH_SPEND_KEY_AND_VIEW_KEY: u8 = 1;
pub const PATH_SEED: u8 = 2;


/// The point H of the amount commitments.
const H_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea, 0x6c, 0x72, 0x51,
    0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

/// One legacy output as `LegacyOwnedOutput` holds it; invalid fields are zero.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegacyOutput {
    pub owner_commitment: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub amount_commitment_valid: bool,
    pub open_amount: u64,
    pub open_amount_valid: bool,
    pub tx_key: [u8; 32],
    pub tx_key_valid: bool,
    pub tx_aux_key: [u8; 32],
    pub tx_aux_key_valid: bool,
    pub index: u64,
    pub encrypted_amount: [u8; 8],
    pub encrypted_amount_valid: bool,
    pub encrypted_mask_long: [u8; 32],
    pub encrypted_amount_long: [u8; 32],
    pub encrypted_mask_and_amount_long_valid: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Statement {
    pub legacy_key_image: [u8; 32],
    #[serde(with = "pqbytes")]
    pub pq_owner_commitment: Pq,
    #[serde(with = "pqbytes")]
    pub pq_amount_commitment: Pq,
    pub path: u8,
}

/// The private inputs; the comment on each field is its name in the equations.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Witness {
    pub output: LegacyOutput,            // L
    pub leaf_index: u64,                 // j
    pub merkle_path: Vec<[u8; 32]>,      // membership of L
    pub output_secret_key: [u8; 32],     // x
    pub amount: u64,                     // a
    #[serde(with = "pqbytes")]
    pub pq_amount_randomness: Pq,        // pq_amount_randomness
    pub amount_mask: [u8; 32],           // z
    pub amount_mask_valid: bool,
    pub view_secret_key: [u8; 32],       // sk_view
    pub tx_key_used: bool,
    pub tx_aux_key_used: bool,
    pub view_secret_key_valid: bool,
    pub key_derivation_scheme: u8,       // scheme
    pub seed_derived: Vec<u8>,           // seed_derived_bytes
    pub spend_secret_key: [u8; 32],      // sk_spend
    pub subaddress_major: u32,           // major
    pub subaddress_minor: u32,           // minor
    pub address_secret_key: [u8; 32],    // s
    pub key_derivation_valid: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Input {
    pub statement: Statement,
    pub witness: Witness,
}

/// What the proof makes public: the legacy root it was made against, and the statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicValues {
    pub legacy_root: [u8; 32],
    pub statement_key_image: [u8; 32],
    pub pq_owner_commitment: Pq,
    pub pq_amount_commitment: Pq,
    pub path: u8,
}

/// legacy root (32), legacy key image (32), PQ owner and amount commitments (48 each), path.
pub const PUBLIC_VALUES_SIZE: usize = 32 * 2 + PQ * 2 + 1;

impl PublicValues {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_VALUES_SIZE);
        out.extend_from_slice(&self.legacy_root);
        out.extend_from_slice(&self.statement_key_image);
        out.extend_from_slice(&self.pq_owner_commitment);
        out.extend_from_slice(&self.pq_amount_commitment);
        out.push(self.path);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != PUBLIC_VALUES_SIZE {
            return None;
        }
        let a = |o: usize| -> [u8; 32] { b[o..o + 32].try_into().unwrap() };
        let q = |o: usize| -> Pq { b[o..o + PQ].try_into().unwrap() };
        Some(Self {
            legacy_root: a(0),
            statement_key_image: a(32),
            pq_owner_commitment: q(64),
            pq_amount_commitment: q(64 + PQ),
            path: b[64 + 2 * PQ],
        })
    }
}

// hashing

/// 48 bytes, the size of a PQ value: Keccak-256 of the parts, then 16 bytes of Keccak-256 of "second" and the parts.
pub fn keccak48(parts: &[&[u8]]) -> Pq {
    let mut out = [0u8; PQ];
    out[..32].copy_from_slice(&keccak(parts));
    let mut second: Vec<&[u8]> = vec![b"second"];
    second.extend_from_slice(parts);
    out[32..].copy_from_slice(&keccak(&second)[..16]);
    out
}

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut k = Keccak::v256();
    for p in parts {
        k.update(p);
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Hs: Keccak, mod the group order.
fn hs(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak(parts))
}

fn reduce(b: &[u8; 32]) -> Scalar {
    Scalar::from_bytes_mod_order(*b)
}

fn amount_scalar(a: u64) -> Scalar {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&a.to_le_bytes());
    Scalar::from_bytes_mod_order(b)
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

// the Merkle tree of legacy outputs; must match src/pq_migration/pq_migration.cpp

pub fn leaf_bytes(l: &LegacyOutput) -> Vec<u8> {
    let flags = (l.amount_commitment_valid as u8)
        | (l.open_amount_valid as u8) << 1
        | (l.tx_key_valid as u8) << 2
        | (l.tx_aux_key_valid as u8) << 3
        | (l.encrypted_amount_valid as u8) << 4
        | (l.encrypted_mask_and_amount_long_valid as u8) << 5;
    let mut b = Vec::with_capacity(7 + 32 + 1 + 32 + 8 + 32 + 32 + 8 + 8 + 32 + 32);
    b.extend_from_slice(b"pq_leaf");
    b.extend_from_slice(&l.owner_commitment);
    b.push(flags);
    b.extend_from_slice(&l.amount_commitment);
    b.extend_from_slice(&l.open_amount.to_le_bytes());
    b.extend_from_slice(&l.tx_key);
    b.extend_from_slice(&l.tx_aux_key);
    b.extend_from_slice(&l.index.to_le_bytes());
    b.extend_from_slice(&l.encrypted_amount);
    b.extend_from_slice(&l.encrypted_mask_long);
    b.extend_from_slice(&l.encrypted_amount_long);
    b
}

pub fn leaf_hash(l: &LegacyOutput) -> [u8; 32] {
    keccak(&[&leaf_bytes(l)])
}

/// zero_hashes()[h]: the root of an empty subtree of height h.
pub fn zero_hashes() -> Vec<[u8; 32]> {
    let mut z = vec![[0u8; 32]; MERKLE_DEPTH + 1];
    for i in 0..MERKLE_DEPTH {
        z[i + 1] = keccak(&[&z[i], &z[i]]);
    }
    z
}

/// The most legacy outputs one migration proof may cover.
pub const MAX_BATCH: usize = 64;

/// Several migrations in one proof, against one legacy root, bound to the hash of their notes (as a transfer is),
/// so nobody who relays the proof can swap a note.
#[derive(Clone, Serialize, Deserialize)]
pub struct MigrationBatch {
    pub inputs: Vec<Input>,
    #[serde(with = "pqbytes")]
    pub notes_hash: Pq,
}

/// A batch's public bytes: legacy root (32), notes hash (48), count (4), then per migration the legacy key image
/// (32), the PQ owner and amount commitments (48 each) and the path.
pub const BATCH_HEADER: usize = 32 + PQ + 4;
pub const BATCH_ITEM: usize = 32 + 2 * PQ + 1;

/// What a batch proof makes public: the root, the notes hash, and each migration's statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchPublic {
    pub legacy_root: [u8; 32],
    pub notes_hash: Pq,
    pub items: Vec<PublicValues>,
}

impl BatchPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.legacy_root.to_vec();
        out.extend_from_slice(&self.notes_hash);
        out.extend_from_slice(&(self.items.len() as u32).to_le_bytes());
        for p in &self.items {
            out.extend_from_slice(&p.statement_key_image);
            out.extend_from_slice(&p.pq_owner_commitment);
            out.extend_from_slice(&p.pq_amount_commitment);
            out.push(p.path);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < BATCH_HEADER {
            return None;
        }
        let n = u32::from_le_bytes(b[32 + PQ..BATCH_HEADER].try_into().ok()?) as usize;
        if n == 0 || n > MAX_BATCH || b.len() != BATCH_HEADER + BATCH_ITEM * n {
            return None;
        }
        let legacy_root: [u8; 32] = b[..32].try_into().ok()?;
        let q = |off: usize| -> Pq { b[off..off + PQ].try_into().unwrap() };
        let items = (0..n)
            .map(|i| {
                let o = BATCH_HEADER + BATCH_ITEM * i;
                PublicValues {
                    legacy_root,
                    statement_key_image: b[o..o + 32].try_into().unwrap(),
                    pq_owner_commitment: q(o + 32),
                    pq_amount_commitment: q(o + 32 + PQ),
                    path: b[o + 32 + 2 * PQ],
                }
            })
            .collect();
        Some(Self { legacy_root, notes_hash: q(32), items })
    }
}

/// Every migration of the batch holds, all against one root, with distinct key images.
pub fn batch_relation(batch: &MigrationBatch) -> Result<BatchPublic, &'static str> {
    if batch.inputs.is_empty() || batch.inputs.len() > MAX_BATCH {
        return Err("a batch has 1 to MAX_BATCH migrations");
    }
    let mut items: Vec<PublicValues> = Vec::with_capacity(batch.inputs.len());
    for input in &batch.inputs {
        let p = relation(input)?;
        if let Some(first) = items.first() {
            if p.legacy_root != first.legacy_root {
                return Err("the migrations of a batch use one legacy root");
            }
        }
        if items.iter().any(|q| q.statement_key_image == p.statement_key_image) {
            return Err("a key image twice in one batch");
        }
        items.push(p);
    }
    Ok(BatchPublic { legacy_root: items[0].legacy_root, notes_hash: batch.notes_hash, items })
}

/// The most proofs one aggregate proof may cover.
pub const MAX_AGGREGATE: usize = 256;

/// Many proofs of this program in one: the program's verifying key hash and each proof's public values. The guest
/// checks every proof (SP1 deferred proofs) before it commits; the relation here only checks the shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregate {
    pub vk: [u32; 8],
    pub items: Vec<Vec<u8>>,
}

impl Aggregate {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.vk.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.extend_from_slice(&(self.items.len() as u32).to_le_bytes());
        for item in &self.items {
            out.extend_from_slice(&(item.len() as u32).to_le_bytes());
            out.extend_from_slice(item);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let word = |o: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?)) };
        let mut vk = [0u32; 8];
        for (i, w) in vk.iter_mut().enumerate() {
            *w = word(4 * i)?;
        }
        let n = word(32)? as usize;
        if n == 0 || n > MAX_AGGREGATE {
            return None;
        }
        let mut items = Vec::with_capacity(n);
        let mut o = 36;
        for _ in 0..n {
            let len = word(o)? as usize;
            items.push(b.get(o + 4..o + 4 + len)?.to_vec());
            o += 4 + len;
        }
        (o == b.len()).then_some(Self { vk, items })
    }
}

/// An aggregate holds 1 to MAX_AGGREGATE proofs of migrations, batches or transfers (not of other aggregates).
pub fn aggregate_relation(a: &Aggregate) -> Result<Aggregate, &'static str> {
    if a.items.is_empty() || a.items.len() > MAX_AGGREGATE {
        return Err("an aggregate has 1 to MAX_AGGREGATE proofs");
    }
    for item in &a.items {
        match GuestPublic::from_bytes(item) {
            None => return Err("an aggregated proof has public values of an unknown shape"),
            Some(GuestPublic::Aggregate(_)) => return Err("an aggregate of aggregates"),
            Some(_) => {}
        }
    }
    Ok(a.clone())
}

/// SHA-256, the hash SP1 uses for the public values a proof commits.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// What the guest program reads: a migration, a PQ transfer, a batch of migrations, or an aggregate of proofs.
#[derive(Clone, Serialize, Deserialize)]
pub enum GuestInput {
    Migration(Input),
    Transfer(transfer::Transfer),
    MigrationBatch(MigrationBatch),
    Aggregate(Aggregate),
}

/// What the guest program commits: a tag byte (0 migration, 1 transfer, 2 migration batch, 3 aggregate), then the
/// public values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestPublic {
    Migration(PublicValues),
    Transfer(transfer::TransferPublic),
    MigrationBatch(BatchPublic),
    Aggregate(Aggregate),
}

impl GuestPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            GuestPublic::Migration(p) => [vec![0u8], p.to_bytes()].concat(),
            GuestPublic::Transfer(p) => [vec![1u8], p.to_bytes()].concat(),
            GuestPublic::MigrationBatch(p) => [vec![2u8], p.to_bytes()].concat(),
            GuestPublic::Aggregate(p) => [vec![3u8], p.to_bytes()].concat(),
        }
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b.first()? {
            0 => PublicValues::from_bytes(&b[1..]).map(GuestPublic::Migration),
            1 => transfer::TransferPublic::from_bytes(&b[1..]).map(GuestPublic::Transfer),
            2 => BatchPublic::from_bytes(&b[1..]).map(GuestPublic::MigrationBatch),
            3 => Aggregate::from_bytes(&b[1..]).map(GuestPublic::Aggregate),
            _ => None,
        }
    }
}

pub fn guest(input: &GuestInput) -> Result<GuestPublic, &'static str> {
    match input {
        GuestInput::Migration(i) => relation(i).map(GuestPublic::Migration),
        GuestInput::Transfer(t) => transfer::transfer_relation(t).map(GuestPublic::Transfer),
        GuestInput::MigrationBatch(b) => batch_relation(b).map(GuestPublic::MigrationBatch),
        GuestInput::Aggregate(a) => aggregate_relation(a).map(GuestPublic::Aggregate),
    }
}

pub fn merkle_root_from_path(leaf: [u8; 32], index: u64, path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if path.len() != MERKLE_DEPTH || index >= (1u64 << MERKLE_DEPTH) {
        return None;
    }
    let mut node = leaf;
    for (level, sibling) in path.iter().enumerate() {
        node = if (index >> level) & 1 == 0 {
            keccak(&[&node, sibling])
        } else {
            keccak(&[sibling, &node])
        };
    }
    Some(node)
}

// curve helpers, as crypto-ops does them

fn point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*bytes).decompress()
}

fn compress(p: &EdwardsPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

/// Checks the relation; returns the public values on success.
pub fn relation(input: &Input) -> Result<PublicValues, &'static str> {
    let st = &input.statement;
    let w = &input.witness;
    let l = &w.output;
    let path = st.path;
    if path > PATH_SEED {
        return Err("unknown path");
    }

    // 1. membership: L is a leaf under the public root
    let legacy_root =
        merkle_root_from_path(leaf_hash(l), w.leaf_index, &w.merkle_path).ok_or("bad merkle path")?;

    // 2. ownership: L.owner_commitment = x·G
    let x = reduce(&w.output_secret_key);
    if compress(&EdwardsPoint::mul_base(&x)) != l.owner_commitment {
        return Err("equation 2");
    }

    // 3. key image: I = x·Hp(L.owner_commitment)
    if compress(&(x * hash_to_ec(&l.owner_commitment))) != st.legacy_key_image {
        return Err("equation 3");
    }

    // 4. amount
    if l.open_amount_valid {
        if w.amount != l.open_amount {
            return Err("equation 4a");
        }
    } else if l.amount_commitment_valid && w.amount_mask_valid {
        let h = point(&H_BYTES).ok_or("H")?;
        let c = EdwardsPoint::vartime_double_scalar_mul_basepoint(&amount_scalar(w.amount), &h, &reduce(&w.amount_mask));
        if compress(&c) != l.amount_commitment {
            return Err("equation 4b");
        }
    } else {
        return Err("equation 4");
    }

    // wallet2 scanning of the output
    let mut k = Scalar::ZERO;
    if path == PATH_SPEND_KEY_AND_VIEW_KEY || path == PATH_SEED {
        if !w.view_secret_key_valid {
            return Err("no view key");
        }
        // 5. shared scalar
        let r_bytes = if w.tx_key_used && !w.tx_aux_key_used && l.tx_key_valid {
            &l.tx_key
        } else if w.tx_aux_key_used && !w.tx_key_used && l.tx_aux_key_valid {
            &l.tx_aux_key
        } else {
            return Err("equation 5");
        };
        let r = point(r_bytes).ok_or("equation 5: R is not a point")?;
        let d = compress(&(reduce(&w.view_secret_key) * r).mul_by_cofactor());
        let mut dk = d.to_vec();
        varint(l.index, &mut dk);
        k = hs(&[&dk]);
        let k_bytes = k.to_bytes();

        // 7. hidden amount
        if l.encrypted_amount_valid {
            let pad = keccak(&[b"amount", &k_bytes]);
            let mut a = [0u8; 8];
            for i in 0..8 {
                a[i] = l.encrypted_amount[i] ^ pad[i];
            }
            if u64::from_le_bytes(a) != w.amount {
                return Err("equation 7a.1");
            }
            if hs(&[b"commitment_mask", &k_bytes]).to_bytes() != w.amount_mask {
                return Err("equation 7a.2");
            }
        } else if l.encrypted_mask_and_amount_long_valid {
            let first = hs(&[&k_bytes]);
            if (reduce(&l.encrypted_mask_long) - first).to_bytes() != w.amount_mask {
                return Err("equation 7b.1");
            }
            let second = hs(&[&first.to_bytes()]);
            if reduce(&l.encrypted_amount_long) - second != amount_scalar(w.amount) {
                return Err("equation 7b.2");
            }
        }
    }

    // wallet2 compatible key derivation
    if path == PATH_SEED {
        if !w.key_derivation_valid {
            return Err("no key derivation");
        }
        // 6. x = k + s
        if (k + reduce(&w.address_secret_key)).to_bytes() != w.output_secret_key {
            return Err("equation 6");
        }
        // 8. the keys from seed_derived_bytes, by scheme; wallet2_electrum has no hash before sk_spend and is refused
        if w.key_derivation_scheme == kdf::WALLET2_ELECTRUM {
            return Err("equation 8a: wallet2_electrum is refused on path 3");
        }
        let (spend, view) = kdf::derive_keys(w.key_derivation_scheme, &w.seed_derived).ok_or("equation 8: bad scheme or seed bytes")?;
        if spend != w.spend_secret_key {
            return Err("equation 8 (spend key)");
        }
        if view != w.view_secret_key {
            return Err("equation 8 (view key)");
        }
        // 9. subaddress scalar
        let m = if w.subaddress_major == 0 && w.subaddress_minor == 0 {
            Scalar::ZERO
        } else {
            hs(&[b"SubAddr\0", &w.view_secret_key, &w.subaddress_major.to_le_bytes(), &w.subaddress_minor.to_le_bytes()])
        };
        // 10. s = sk_spend + m
        if (reduce(&w.spend_secret_key) + m).to_bytes() != w.address_secret_key {
            return Err("equation 10");
        }
    }

    // 11. new output: pq_amount_commitment = H(AMOUNT; r, a), the transfer side's Poseidon2 commitment
    if transfer::amount_commitment(w.amount, &w.pq_amount_randomness) != st.pq_amount_commitment {
        return Err("equation 11");
    }

    Ok(PublicValues {
        legacy_root,
        statement_key_image: st.legacy_key_image,
        pq_owner_commitment: st.pq_owner_commitment,
        pq_amount_commitment: st.pq_amount_commitment,
        path,
    })
}
