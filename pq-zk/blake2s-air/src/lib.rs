//! The BLAKE2s compression function as a Plonky3 AIR, one compression a row. Adapted from Plonky3's p3-blake3-air
//! (MIT or Apache-2.0): BLAKE2s and BLAKE3 share the G function; BLAKE2s runs 10 rounds with the sigma message
//! schedule, starts from IV[4..8] xor (t0, t1, f0, f1), and outputs h xor v[0..8] xor v[8..16].
//! Assumes the field size is between 2^20 and 2^32.

extern crate alloc;

mod air;
mod columns;
mod constants;
mod generation;
pub mod rows;

pub use air::*;
pub use columns::*;
pub use constants::{iv, schedule, BITS_PER_LIMB, ROUNDS, SIGMA, U32_LIMBS};
pub use generation::*;
