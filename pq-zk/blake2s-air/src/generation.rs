use alloc::vec::Vec;
use core::array;

use p3_air::utils::u32_to_bits_le;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use tracing::instrument;

use crate::columns::{Blake2sCols, NUM_BLAKE2S_COLS};
use crate::constants::{IV, ROUNDS, iv, schedule};
use crate::{Blake2sState, FullRound};

// TODO: Take generic iterable
#[instrument(name = "generate Blake2s trace", skip_all)]
/// One row per compression; each input is (message block, chaining value h, [t0, t1, f0, f1]).
pub fn generate_trace_rows<F: PrimeField64>(
    inputs: Vec<([u32; 16], [u32; 8], [u32; 4])>,
    extra_capacity_bits: usize,
) -> RowMajorMatrix<F> {
    let num_rows = inputs.len();
    assert!(
        num_rows.is_power_of_two(),
        "Callers expected to pad inputs to VECTOR_LEN times a power of two"
    );

    let trace_length = num_rows * NUM_BLAKE2S_COLS;

    // We allocate extra_capacity_bits now as this will be needed by the dft.
    let mut long_trace = F::zero_vec(trace_length << extra_capacity_bits);
    long_trace.truncate(trace_length);

    let mut trace = RowMajorMatrix::new(long_trace, NUM_BLAKE2S_COLS);
    let (prefix, rows, suffix) = unsafe { trace.values.align_to_mut::<Blake2sCols<F>>() };
    assert!(prefix.is_empty(), "Alignment should match");
    assert!(suffix.is_empty(), "Alignment should match");
    assert_eq!(rows.len(), num_rows);

    rows.par_iter_mut()
        .zip(inputs)
        .for_each(|(row, input)| {
            generate_trace_rows_for_perm(row, input);
        });

    trace
}

/// Each row is one full BLAKE2s compression.
pub fn generate_trace_rows_for_perm<F: PrimeField64>(row: &mut Blake2sCols<F>, input: ([u32; 16], [u32; 8], [u32; 4])) {
    let (m, h, tf) = input;
    row.inputs = array::from_fn(|i| u32_to_bits_le(m[i]));
    row.chaining_values = array::from_fn(|i| array::from_fn(|j| u32_to_bits_le(h[4 * i + j])));
    row.counter_flags = array::from_fn(|i| u32_to_bits_le(tf[i]));
    let row3: [u32; 4] = array::from_fn(|i| iv(4 + i) ^ tf[i]);
    row.initial_row3 = array::from_fn(|i| u32_to_bits_le(row3[i]));
    row.initial_row0 = array::from_fn(|i| [F::from_u16(h[i] as u16), F::from_u16((h[i] >> 16) as u16)]);
    row.initial_row2 = array::from_fn(|i| [F::from_u16(IV[i][0]), F::from_u16(IV[i][1])]);

    let mut state = [[h[0], h[1], h[2], h[3]], [h[4], h[5], h[6], h[7]], [iv(0), iv(1), iv(2), iv(3)], row3];
    for r in 0..ROUNDS {
        generate_trace_row_for_round(&mut row.full_rounds[r], &mut state, &schedule(&m, r));
    }

    let lo: [u32; 4] = array::from_fn(|i| state[0][i] ^ state[2][i]);
    let hi: [u32; 4] = array::from_fn(|i| state[1][i] ^ state[3][i]);
    row.final_round_helpers = array::from_fn(|i| u32_to_bits_le(state[2][i]));
    row.outputs[0] = array::from_fn(|i| u32_to_bits_le(lo[i]));
    row.outputs[1] = array::from_fn(|i| u32_to_bits_le(hi[i]));
    row.outputs[2] = array::from_fn(|i| u32_to_bits_le(h[i] ^ lo[i]));
    row.outputs[3] = array::from_fn(|i| u32_to_bits_le(h[4 + i] ^ hi[i]));
}

/// One round on `state`, written to `round_data`.
pub fn generate_round_pub<F: PrimeField64>(round_data: &mut FullRound<F>, state: &mut [[u32; 4]; 4], m_vec: &[u32; 16]) {
    generate_trace_row_for_round(round_data, state, m_vec);
}

fn generate_trace_row_for_round<F: PrimeField64>(
    round_data: &mut FullRound<F>,
    state: &mut [[u32; 4]; 4],
    m_vec: &[u32; 16],
) {
    // We populate the round_data as we iterate through and compute the permutation following the reference implementation.

    // We start by performing the first half of the four column quarter round functions.
    (0..4).for_each(|i| {
        (state[0][i], state[1][i], state[2][i], state[3][i]) = verifiable_half_round(
            state[0][i],
            state[1][i],
            state[2][i],
            state[3][i],
            m_vec[2 * i],
            false,
        );
    });

    // After the first four operations we need to save a copy of the state into the trace.
    save_state_to_trace(&mut round_data.state_prime, state);

    // Next we do the second half of the four column quarter round functions.
    (0..4).for_each(|i| {
        (state[0][i], state[1][i], state[2][i], state[3][i]) = verifiable_half_round(
            state[0][i],
            state[1][i],
            state[2][i],
            state[3][i],
            m_vec[2 * i + 1],
            true,
        );
    });

    // Again we save another copy of the state.
    save_state_to_trace(&mut round_data.state_middle, state);

    // We repeat with the diagonals quarter round function.

    // Do the first half of the four diagonal quarter round functions.
    (0..4).for_each(|i| {
        (
            state[0][i],
            state[1][(i + 1) % 4],
            state[2][(i + 2) % 4],
            state[3][(i + 3) % 4],
        ) = verifiable_half_round(
            state[0][i],
            state[1][(i + 1) % 4],
            state[2][(i + 2) % 4],
            state[3][(i + 3) % 4],
            m_vec[8 + 2 * i],
            false,
        );
    });

    // Save a copy of the state to the trace.
    save_state_to_trace(&mut round_data.state_middle_prime, state);

    // Do the second half of the four diagonal quarter round functions.
    (0..4).for_each(|i| {
        (
            state[0][i],
            state[1][(i + 1) % 4],
            state[2][(i + 2) % 4],
            state[3][(i + 3) % 4],
        ) = verifiable_half_round(
            state[0][i],
            state[1][(i + 1) % 4],
            state[2][(i + 2) % 4],
            state[3][(i + 3) % 4],
            m_vec[9 + 2 * i],
            true,
        );
    });

    // Save a copy of the state to the trace.
    save_state_to_trace(&mut round_data.state_output, state);
}

/// Perform half of a quarter round on the given elements.
///
/// The boolean flag, indicates whether this is the first (false) or second (true) half round.
const fn verifiable_half_round(
    mut a: u32,
    mut b: u32,
    mut c: u32,
    mut d: u32,
    m: u32,
    flag: bool,
) -> (u32, u32, u32, u32) {
    let (rot_1, rot_2) = if flag { (8, 7) } else { (16, 12) };

    // The first summation:
    a = a.wrapping_add(b);
    a = a.wrapping_add(m);

    // The first xor:
    d = (d ^ a).rotate_right(rot_1);

    // The second summation:
    c = c.wrapping_add(d);

    // The second xor:
    b = (b ^ c).rotate_right(rot_2);

    (a, b, c, d)
}

fn save_state_to_trace<R: PrimeCharacteristicRing>(
    trace: &mut Blake2sState<R>,
    state: &[[u32; 4]; 4],
) {
    trace.row0 = array::from_fn(|i| {
        [
            R::from_u16(state[0][i] as u16), // Store the bottom 16 bits packed.
            R::from_u16((state[0][i] >> 16) as u16), // Store the top 16 bits packed.
        ]
    });
    trace.row1 = array::from_fn(|i| u32_to_bits_le(state[1][i])); // Store all 32 bits unpacked.
    trace.row2 = array::from_fn(|i| {
        [
            R::from_u16(state[2][i] as u16), // Store the bottom 16 bits packed.
            R::from_u16((state[2][i] >> 16) as u16), // Store the top 16 bits packed.
        ]
    });
    trace.row3 = array::from_fn(|i| u32_to_bits_le(state[3][i])); // Store all 32 bits unpacked.
}


/// The BLAKE2s compression of block `m` with chaining value `h` and [t0, t1, f0, f1]: the new chaining value.
pub fn compress(m: &[u32; 16], h: &[u32; 8], tf: [u32; 4]) -> [u32; 8] {
    let mut state = [[h[0], h[1], h[2], h[3]], [h[4], h[5], h[6], h[7]], [iv(0), iv(1), iv(2), iv(3)], array::from_fn(|i| iv(4 + i) ^ tf[i])];
    for r in 0..ROUNDS {
        let s = schedule(m, r);
        let mut f = |a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
            let (mut va, mut vb, mut vc, mut vd) = (state[0][a], state[1][b], state[2][c], state[3][d]);
            (va, vb, vc, vd) = verifiable_half_round(va, vb, vc, vd, x, false);
            (va, vb, vc, vd) = verifiable_half_round(va, vb, vc, vd, y, true);
            state[0][a] = va; state[1][b] = vb; state[2][c] = vc; state[3][d] = vd;
        };
        for i in 0..4 {
            f(i, i, i, i, s[2 * i], s[2 * i + 1]);
        }
        for i in 0..4 {
            f(i, (i + 1) % 4, (i + 2) % 4, (i + 3) % 4, s[8 + 2 * i], s[9 + 2 * i]);
        }
    }
    array::from_fn(|i| h[i] ^ state[i / 4][i % 4] ^ state[2 + i / 4][i % 4])
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::borrow::Borrow;

    use blake2::{Blake2s256, Digest};
    use p3_air::check_constraints;
    use p3_koala_bear::KoalaBear;
    use p3_matrix::Matrix;

    use super::generate_trace_rows;
    use crate::constants::iv;
    use crate::{Blake2sAir, Blake2sCols};

    /// One 64-byte block hashed with BLAKE2s-256 is one compression: h = IV with the parameter block, t0 = 64, f0 = !0.
    #[test]
    fn one_block_matches_blake2s_256() {
        let msg: [u8; 64] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let m: [u32; 16] = core::array::from_fn(|i| u32::from_le_bytes(msg[4 * i..4 * i + 4].try_into().unwrap()));
        let mut h: [u32; 8] = core::array::from_fn(iv);
        h[0] ^= 0x0101_0020;
        let trace = generate_trace_rows::<KoalaBear>(vec![(m, h, [64, 0, u32::MAX, 0]); 4], 0);
        check_constraints(&Blake2sAir {}, &trace, &[]);
        let row = trace.row_slice(0).unwrap();
        let row: &Blake2sCols<KoalaBear> = (*row).borrow();
        let got: alloc::vec::Vec<u8> = row.outputs[2]
            .iter()
            .chain(row.outputs[3].iter())
            .flat_map(|bits| {
                let w = bits.iter().enumerate().fold(0u32, |w, (j, b)| w | ((*b == p3_field::PrimeCharacteristicRing::ONE) as u32) << j);
                w.to_le_bytes()
            })
            .collect();
        assert_eq!(got, Blake2s256::digest(msg).to_vec());
        let native: alloc::vec::Vec<u8> = super::compress(&m, &h, [64, 0, u32::MAX, 0]).iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(native, got);
    }
}
