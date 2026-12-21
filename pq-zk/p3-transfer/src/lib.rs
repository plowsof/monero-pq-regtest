//! The PQ transfer relation (1 to 4 inputs, 1 to 16 outputs) as a dedicated Plonky3 STARK, zero-knowledge, with no
//! Poseidon anywhere: the relation of `pq-relation/src/transfer.rs` with its BLAKE2s hashes, and BLAKE2s for the
//! proof's own commitments and transcript ([prover]). The public statement is `pq_relation::transfer::TransferPublic`.
//!
//! Each hash `H(tag; a, b, c)` is one BLAKE2s compression and takes 22 rows ([air]): for each input, the address key,
//! owner commitment, amount commitment, leaf, 32 Merkle levels and the key image; then each output's amount
//! commitment, then three rows that check the balance, one 16-bit limb carry each.
//!
//! Public values, each digest as 16 limbs of 16 bits: root, fee (4 limbs), notes hash, the key images, then each
//! output's amount and owner commitments, then one enable bit per input slot and per output slot. The owner
//! commitments and the notes hash are only bound by the transcript.
//!
//! Every transfer is proved in one canonical shape, `CANONICAL` (4 input slots, 16 output slots), so every transfer
//! proof has the same verifier. A transfer with fewer inputs or outputs leaves slots disabled: a disabled slot's root,
//! key image and commitment are not checked, its amount must be zero, its public values are zero, and enabled slots
//! come first.

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use pq_relation::blake2s as h;
use pq_relation::transfer::TransferPublic;

pub mod air;
pub mod blake2s_table;
#[cfg(feature = "block")]
pub mod block;
pub mod prover;
pub mod sample;

pub use air::TransferAir;

pub type F = KoalaBear;

pub const DEPTH: usize = 32;
pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 16;
pub const CANONICAL: Shape = Shape { inputs: MAX_INPUTS, outputs: MAX_OUTPUTS };

/// Limbs of 16 bits in a digest.
pub const L: usize = 16;
pub(crate) const PV_ROOT: usize = 0;
pub(crate) const PV_FEE: usize = L;
pub(crate) const PV_NOTES: usize = PV_FEE + 4;
pub const PV_KEY_IMAGES: usize = PV_NOTES + L;
/// Each output's amount commitment, then its owner commitment.
pub const PV_OUTPUTS: usize = PV_KEY_IMAGES + L * MAX_INPUTS;
pub const PV_EN_IN: usize = PV_OUTPUTS + 2 * L * MAX_OUTPUTS;
pub const PV_EN_OUT: usize = PV_EN_IN + MAX_INPUTS;
pub const NUM_PUBLIC: usize = PV_EN_OUT + MAX_OUTPUTS;

/// The shape of a transfer: its numbers of inputs and outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub inputs: usize,
    pub outputs: usize,
}

impl Shape {
    pub fn new(inputs: usize, outputs: usize) -> Option<Self> {
        ((1..=MAX_INPUTS).contains(&inputs) && (1..=MAX_OUTPUTS).contains(&outputs)).then_some(Self { inputs, outputs })
    }
}

/// 32 bytes as 16 limbs of 16 bits (little-endian).
fn limbs(b: &[u8; h::BYTES]) -> impl Iterator<Item = F> + '_ {
    b.chunks_exact(2).map(|c| F::from_u16(u16::from_le_bytes([c[0], c[1]])))
}

/// The public values of a statement; None if its shape is out of range.
pub fn public_values(p: &TransferPublic) -> Option<Vec<F>> {
    Shape::new(p.key_images.len(), p.outputs.len())?;
    let mut pv = Vec::with_capacity(NUM_PUBLIC);
    pv.extend(limbs(&p.pq_root));
    pv.extend((0..4).map(|j| F::from_u64((p.fee >> (16 * j)) & 0xffff)));
    pv.extend(limbs(&p.notes_hash));
    for ki in &p.key_images {
        pv.extend(limbs(ki));
    }
    pv.extend(core::iter::repeat_n(F::ZERO, L * (MAX_INPUTS - p.key_images.len())));
    for (owner, amount) in &p.outputs {
        pv.extend(limbs(amount));
        pv.extend(limbs(owner));
    }
    pv.extend(core::iter::repeat_n(F::ZERO, 2 * L * (MAX_OUTPUTS - p.outputs.len())));
    pv.extend((0..MAX_INPUTS).map(|i| F::from_bool(i < p.key_images.len())));
    pv.extend((0..MAX_OUTPUTS).map(|j| F::from_bool(j < p.outputs.len())));
    debug_assert_eq!(pv.len(), NUM_PUBLIC);
    Some(pv)
}

/// The private witness of one input.
#[derive(Clone)]
pub struct Input {
    pub spend_key: [u8; h::BYTES],
    pub image_key: [u8; h::BYTES],
    pub rho: [u8; h::BYTES],
    pub amount: u64,
    pub randomness: [u8; h::BYTES],
    pub leaf_index: u32,
    pub path: Vec<[u8; h::BYTES]>,
}

#[derive(Clone)]
pub struct Output {
    pub owner_commitment: [u8; h::BYTES],
    pub amount: u64,
    pub randomness: [u8; h::BYTES],
}

/// A transfer: its witness and the parts of its statement (root, fee, notes hash) the witness does not give.
#[derive(Clone)]
pub struct Transfer {
    pub pq_root: [u8; h::BYTES],
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub notes_hash: [u8; h::BYTES],
}

impl Transfer {
    pub fn shape(&self) -> Option<Shape> {
        Shape::new(self.inputs.len(), self.outputs.len())
    }

    /// The statement this witness proves (the key images and commitments it computes).
    pub fn public(&self) -> TransferPublic {
        let d = |b: &[u8; h::BYTES]| h::from_bytes(b);
        TransferPublic {
            pq_root: self.pq_root,
            fee: self.fee,
            notes_hash: self.notes_hash,
            key_images: self
                .inputs
                .iter()
                .map(|i| {
                    let owner = h::owner_commitment(&h::apk(&d(&i.spend_key), &d(&i.image_key)), &d(&i.rho));
                    let leaf = h::leaf(&owner, &h::amount_commitment(i.amount, &d(&i.randomness)));
                    h::to_bytes(&h::key_image(&d(&i.image_key), &leaf))
                })
                .collect(),
            outputs: self
                .outputs
                .iter()
                .map(|o| (o.owner_commitment, h::to_bytes(&h::amount_commitment(o.amount, &d(&o.randomness)))))
                .collect(),
        }
    }

    /// The main trace, in the canonical shape. The relation is not checked here: an invalid transfer gives a trace
    /// the proof refuses.
    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        self.shape().expect("1 to 4 inputs, 1 to 16 outputs");
        air::trace(self, rows)
    }
}
