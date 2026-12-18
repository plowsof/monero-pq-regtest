use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use crate::constants::{ROUNDS, U32_LIMBS};

/// Columns for a Blake-3 AIR which computes one permutation per row.
///
/// This is a pretty wide trace but that should be fine.
#[repr(C)]
pub struct Blake2sCols<T> {
    // The inputs to the hash function.
    pub inputs: [[T; 32]; 16],

    // The chaining values are the first eight outputs of the previous compression.
    pub chaining_values: [[[T; 32]; 4]; 2],

    // A few auxiliary values use to flesh out the first state.
    /// t0, t1, f0, f1: the byte counter and the finalization flags.
    pub counter_flags: [[T; 32]; 4],
    /// v[12..16] = IV[4..8] xor (t0, t1, f0, f1), as bits.
    pub initial_row3: [[T; 32]; 4],

    // It should be possible to remove these two but this makes a negligible difference to the overall width of the trace.
    pub initial_row0: [[T; U32_LIMBS]; 4],
    pub initial_row2: [[T; U32_LIMBS]; 4],

    pub full_rounds: [FullRound<T>; ROUNDS],

    pub final_round_helpers: [[T; 32]; 4],

    pub outputs: [[[T; 32]; 4]; 4],
}

/// A state at a single instance of time.
///
/// Rows `0` and `2` are saved as `2` `16` bit limbs.
/// Rows `1` and `3` are saved as `32` boolean values.
#[repr(C)]
pub struct Blake2sState<T> {
    pub row0: [[T; U32_LIMBS]; 4],
    pub row1: [[T; 32]; 4],
    pub row2: [[T; U32_LIMBS]; 4],
    pub row3: [[T; 32]; 4],
}

/// Full round columns.
#[repr(C)]
pub struct FullRound<T> {
    // A full round of the Blake2s hash consists of 2 sub rounds each containing 4 applications
    // of the quarter round function.
    //
    // In the first sub round, the quarter round function is applied to each column of the matrix.
    // In the second sub round, the quarter round function is applied to each left-right diagonal of the matrix.
    //
    // We use the output of the previous row to get the input to this row.
    //
    /// The outputs after applying the first half of the column quarter round functions.
    pub state_prime: Blake2sState<T>,

    /// The outputs after the first sub round.
    pub state_middle: Blake2sState<T>,

    /// The outputs after applying the first half of the diagonal quarter round functions.
    pub state_middle_prime: Blake2sState<T>,

    /// This will also be the input to the next row.
    pub state_output: Blake2sState<T>,
}

/// Data needed to verify a single quarter round function.
#[repr(C)]
pub(crate) struct QuarterRound<'a, T, U> {
    // The inputs to the quarter round function.
    pub a: &'a [T; U32_LIMBS],
    pub b: &'a [T; 32],
    pub c: &'a [T; U32_LIMBS],
    pub d: &'a [T; 32],

    pub m_two_i: &'a [U; U32_LIMBS], // m_{2i}

    // The state after the first half of the quarter round function.
    pub a_prime: &'a [T; U32_LIMBS],
    pub b_prime: &'a [T; 32],
    pub c_prime: &'a [T; U32_LIMBS],
    pub d_prime: &'a [T; 32],

    pub m_two_i_plus_one: &'a [U; U32_LIMBS], // m_{2i + 1}

    // The output from the quarter round function.
    pub a_output: &'a [T; U32_LIMBS],
    pub b_output: &'a [T; 32],
    pub c_output: &'a [T; U32_LIMBS],
    pub d_output: &'a [T; 32],
}

pub const NUM_BLAKE2S_COLS: usize = size_of::<Blake2sCols<u8>>();

impl<T> Borrow<Blake2sCols<T>> for [T] {
    fn borrow(&self) -> &Blake2sCols<T> {
        debug_assert_eq!(self.len(), NUM_BLAKE2S_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<Blake2sCols<T>>() };
        debug_assert!(prefix.is_empty(), "Alignment should match");
        debug_assert!(suffix.is_empty(), "Alignment should match");
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<Blake2sCols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut Blake2sCols<T> {
        debug_assert_eq!(self.len(), NUM_BLAKE2S_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<Blake2sCols<T>>() };
        debug_assert!(prefix.is_empty(), "Alignment should match");
        debug_assert!(suffix.is_empty(), "Alignment should match");
        debug_assert_eq!(shorts.len(), 1);
        &mut shorts[0]
    }
}
