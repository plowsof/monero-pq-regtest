use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;

use itertools::izip;
use p3_air::utils::{add2, add3, pack_bits_le, xor_32_shift};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

use crate::columns::{Blake2sCols, NUM_BLAKE2S_COLS};
use crate::constants::{BITS_PER_LIMB, IV, ROUNDS, iv, schedule};
use crate::{Blake2sState, FullRound, QuarterRound};

/// Assumes the field size is at least 16 bits.
#[derive(Debug)]
pub struct Blake2sAir {}

impl Blake2sAir {
    /// Verify that the quarter round function has been correctly computed.
    ///
    /// We assume that the values in a, b, c, d have all been range checked to be
    /// either boolean (for b, d) or < 2^16 (for a, c). This both range checks all x', x''
    /// and auxiliary variables as well as checking the relevant constraints between
    /// them to conclude that the outputs are correct given the inputs.
    pub(crate) fn quarter_round_function<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        trace: &QuarterRound<'_, <AB as AirBuilder>::Var, <AB as AirBuilder>::Expr>,
    ) {
        // We need to pack some bits together to verify the additions.
        // First we verify a' = a + b + m_{2i} mod 2^32
        let b_0_16 = pack_bits_le(trace.b[..BITS_PER_LIMB].iter().copied());
        let b_16_32 = pack_bits_le(trace.b[BITS_PER_LIMB..].iter().copied());

        add3(
            builder,
            trace.a_prime,
            trace.a,
            &[b_0_16, b_16_32],
            trace.m_two_i,
        );

        // Next we verify that d' = (a' ^ d) >> 16 which is equivalently:  a' = d ^ (d' << 16)
        // This also range checks d' and a'.
        xor_32_shift(builder, trace.a_prime, trace.d, trace.d_prime, 16);

        // Next we verify c' = c + d' mod 2^32
        let d_prime_0_16 = pack_bits_le(trace.d_prime[..BITS_PER_LIMB].iter().copied());
        let d_prime_16_32 = pack_bits_le(trace.d_prime[BITS_PER_LIMB..].iter().copied());
        add2(
            builder,
            trace.c_prime,
            trace.c,
            &[d_prime_0_16, d_prime_16_32],
        );

        // Next we verify that b' = (c' ^ b) >> 12 which is equivalently: c' = b ^ (b' << 12)
        // This also range checks b' and c'.
        xor_32_shift(builder, trace.c_prime, trace.b, trace.b_prime, 12);

        // Next we verify a'' = a' + b' + m_{2i + 1} mod 2^32
        let b_prime_0_16 = pack_bits_le(trace.b_prime[..BITS_PER_LIMB].iter().copied());
        let b_prime_16_32 = pack_bits_le(trace.b_prime[BITS_PER_LIMB..].iter().copied());

        add3(
            builder,
            trace.a_output,
            trace.a_prime,
            &[b_prime_0_16, b_prime_16_32],
            trace.m_two_i_plus_one,
        );

        // Next we verify that d'' = (a'' ^ d') << 8 which is equivalently: a'' = d' ^ (d'' << 8)
        // This also range checks d'' and a''.

        xor_32_shift(builder, trace.a_output, trace.d_prime, trace.d_output, 8);

        // Next we verify c'' = c' + d'' mod 2^32
        let d_output_0_16 = pack_bits_le(trace.d_output[..BITS_PER_LIMB].iter().copied());
        let d_output_16_32 = pack_bits_le(trace.d_output[BITS_PER_LIMB..].iter().copied());
        add2(
            builder,
            trace.c_output,
            trace.c_prime,
            &[d_output_0_16, d_output_16_32],
        );

        // Finally we verify that b'' = (c'' ^ b') << 7 which is equivalently: c'' = b' ^ (b'' << 7)
        // This also range checks b'' and c''.
        xor_32_shift(builder, trace.c_output, trace.b_prime, trace.b_output, 7);

        // Assuming all checks pass, a'', b'', c'', d'' are the correct values and have all been range checked.
    }

    /// Given data for a full round, produce the data corresponding to a
    /// single application of the quarter round function on a column.
    const fn full_round_to_column_quarter_round<'a, T: Copy, U>(
        &self,
        input: &'a Blake2sState<T>,
        round_data: &'a FullRound<T>,
        m_vector: &'a [[U; 2]; 16],
        index: usize,
    ) -> QuarterRound<'a, T, U> {
        QuarterRound {
            a: &input.row0[index],
            b: &input.row1[index],
            c: &input.row2[index],
            d: &input.row3[index],

            m_two_i: &m_vector[2 * index],

            a_prime: &round_data.state_prime.row0[index],
            b_prime: &round_data.state_prime.row1[index],
            c_prime: &round_data.state_prime.row2[index],
            d_prime: &round_data.state_prime.row3[index],

            m_two_i_plus_one: &m_vector[2 * index + 1],

            a_output: &round_data.state_middle.row0[index],
            b_output: &round_data.state_middle.row1[index],
            c_output: &round_data.state_middle.row2[index],
            d_output: &round_data.state_middle.row3[index],
        }
    }

    /// Given data for a full round, produce the data corresponding to a
    /// single application of the quarter round function on a diagonal.
    const fn full_round_to_diagonal_quarter_round<'a, T: Copy, U>(
        &self,
        round_data: &'a FullRound<T>,
        m_vector: &'a [[U; 2]; 16],
        index: usize,
    ) -> QuarterRound<'a, T, U> {
        QuarterRound {
            a: &round_data.state_middle.row0[index],
            b: &round_data.state_middle.row1[(index + 1) % 4],
            c: &round_data.state_middle.row2[(index + 2) % 4],
            d: &round_data.state_middle.row3[(index + 3) % 4],

            m_two_i: &m_vector[2 * index + 8],

            a_prime: &round_data.state_middle_prime.row0[index],
            b_prime: &round_data.state_middle_prime.row1[(index + 1) % 4],
            c_prime: &round_data.state_middle_prime.row2[(index + 2) % 4],
            d_prime: &round_data.state_middle_prime.row3[(index + 3) % 4],

            m_two_i_plus_one: &m_vector[2 * index + 9],

            a_output: &round_data.state_output.row0[index],
            b_output: &round_data.state_output.row1[(index + 1) % 4],
            c_output: &round_data.state_output.row2[(index + 2) % 4],
            d_output: &round_data.state_output.row3[(index + 3) % 4],
        }
    }

    /// Verify a full round of the BLAKE2s permutation.
    fn verify_round<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        input: &Blake2sState<AB::Var>,
        round_data: &FullRound<AB::Var>,
        m_vector: &[[AB::Expr; 2]; 16],
    ) {
        // First we mix the columns.

        // The first column quarter round function involves the states in position: 0, 4, 8, 12
        // Along with the two m_vector elements in the 0 and 1 positions.
        let trace_column_0 =
            self.full_round_to_column_quarter_round(input, round_data, m_vector, 0);
        self.quarter_round_function(builder, &trace_column_0);

        // The next column quarter round function involves the states in position: 1, 5, 9, 13
        // Along with the two m_vector elements in the 2 and 3 positions.
        let trace_column_1 =
            self.full_round_to_column_quarter_round(input, round_data, m_vector, 1);
        self.quarter_round_function(builder, &trace_column_1);

        // The next column quarter round function involves the states in position: 2, 6, 10, 14
        // Along with the two m_vector elements in the 4 and 5 positions.
        let trace_column_2 =
            self.full_round_to_column_quarter_round(input, round_data, m_vector, 2);
        self.quarter_round_function(builder, &trace_column_2);

        // The final column quarter round function involves the states in position: 3, 7, 11, 15
        // Along with the two m_vector elements in the 6 and 7 positions.
        let trace_column_3 =
            self.full_round_to_column_quarter_round(input, round_data, m_vector, 3);
        self.quarter_round_function(builder, &trace_column_3);

        // Second we mix the diagonals.

        // The first diagonal quarter round function involves the states in position: 0, 5, 10, 15
        // Along with the two m_vector elements in the 8 and 9 positions.
        let trace_diagonal_0 = self.full_round_to_diagonal_quarter_round(round_data, m_vector, 0);
        self.quarter_round_function(builder, &trace_diagonal_0);

        // The next diagonal quarter round function involves the states in position: 1, 6, 11, 12
        // Along with the two m_vector elements in the 10 and 11 positions.
        let trace_diagonal_1 = self.full_round_to_diagonal_quarter_round(round_data, m_vector, 1);
        self.quarter_round_function(builder, &trace_diagonal_1);

        // The next diagonal quarter round function involves the states in position: 2, 7, 8, 13
        // Along with the two m_vector elements in the 12 and 13 positions.
        let trace_diagonal_2 = self.full_round_to_diagonal_quarter_round(round_data, m_vector, 2);
        self.quarter_round_function(builder, &trace_diagonal_2);

        // The final diagonal quarter round function involves the states in position: 3, 4, 9, 14
        // Along with the two m_vector elements in the 14 and 15 positions.
        let trace_diagonal_3 = self.full_round_to_diagonal_quarter_round(round_data, m_vector, 3);
        self.quarter_round_function(builder, &trace_diagonal_3);
    }
}

impl Blake2sAir {
    /// One round's constraints: `round_data` from `input`, with the message words `m_vector` in round order.
    pub fn verify_round_pub<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        input: &Blake2sState<AB::Var>,
        round_data: &FullRound<AB::Var>,
        m_vector: &[[AB::Expr; 2]; 16],
    ) {
        self.verify_round(builder, input, round_data, m_vector);
    }
}

impl<F> BaseAir<F> for Blake2sAir {
    fn width(&self) -> usize {
        NUM_BLAKE2S_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder> Air<AB> for Blake2sAir {
    #[inline]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &Blake2sCols<AB::Var> = main.current_slice().borrow();
        self.eval_compression(builder, local);
    }
}

impl Blake2sAir {
    /// The constraints of one compression on `local`, which may be the first `NUM_BLAKE2S_COLS` columns of a wider
    /// row.
    pub fn eval_compression<AB: AirBuilder>(&self, builder: &mut AB, local: &Blake2sCols<AB::Var>) {

        // The inputs, chaining values and counter words are bits.
        local
            .inputs
            .iter()
            .chain(local.chaining_values[0].iter())
            .chain(local.chaining_values[1].iter())
            .chain(local.counter_flags.iter())
            .for_each(|elem| {
                elem.iter().for_each(|&bool| builder.assert_bool(bool));
            });

        // row0 packs the first four chaining values.
        local.chaining_values[0]
            .iter()
            .zip(local.initial_row0)
            .for_each(|(bits, word)| {
                let low_16 = pack_bits_le(bits[..BITS_PER_LIMB].iter().copied());
                let hi_16 = pack_bits_le(bits[BITS_PER_LIMB..].iter().copied());
                builder.assert_eq(low_16, word[0]);
                builder.assert_eq(hi_16, word[1]);
            });

        // row2 holds IV[0..4].
        local
            .initial_row2
            .iter()
            .zip(IV)
            .for_each(|(row_elem, constant)| {
                builder.assert_eq(row_elem[0], AB::Expr::from_u16(constant[0]));
                builder.assert_eq(row_elem[1], AB::Expr::from_u16(constant[1]));
            });

        // row3 = IV[4..8] xor (t0, t1, f0, f1), bit by bit.
        for (k, (v_bits, t_bits)) in local.initial_row3.iter().zip(local.counter_flags.iter()).enumerate() {
            let c = iv(4 + k);
            for (j, (&v, &t)) in v_bits.iter().zip(t_bits.iter()).enumerate() {
                if (c >> j) & 1 == 1 {
                    builder.assert_eq(v, AB::Expr::ONE - t.into());
                } else {
                    builder.assert_eq(v, t);
                }
            }
        }

        let m_values: [[AB::Expr; 2]; 16] = local.inputs.map(|bits| {
            [
                pack_bits_le(bits[..BITS_PER_LIMB].iter().copied()),
                pack_bits_le(bits[BITS_PER_LIMB..].iter().copied()),
            ]
        });

        let initial_state = Blake2sState {
            row0: local.initial_row0,
            row1: local.chaining_values[1],
            row2: local.initial_row2,
            row3: local.initial_row3,
        };

        self.verify_round(builder, &initial_state, &local.full_rounds[0], &schedule(&m_values, 0));
        for r in 1..ROUNDS {
            self.verify_round(
                builder,
                &local.full_rounds[r - 1].state_output,
                &local.full_rounds[r],
                &schedule(&m_values, r),
            );
        }
        let last = &local.full_rounds[ROUNDS - 1].state_output;

        // final_round_helpers = the bits of v[8..12].
        local
            .final_round_helpers
            .iter()
            .zip(last.row2)
            .for_each(|(bits, word)| {
                let low_16 = pack_bits_le(bits[..BITS_PER_LIMB].iter().copied());
                let hi_16 = pack_bits_le(bits[BITS_PER_LIMB..].iter().copied());
                builder.assert_eq(low_16, word[0]);
                builder.assert_eq(hi_16, word[1]);
            });
        local.outputs[0]
            .iter()
            .for_each(|bits| bits.iter().for_each(|&bit| builder.assert_bool(bit)));

        // outputs[0] = v[0..4] xor v[8..12]
        for (out_bits, left_words, right_bits) in izip!(local.outputs[0], last.row0, local.final_round_helpers) {
            xor_32_shift(builder, &left_words, &out_bits, &right_bits, 0);
        }
        // outputs[1] = v[4..8] xor v[12..16]
        for (out_bits, left_bits, right_bits) in izip!(local.outputs[1], last.row1, last.row3) {
            for (out_bit, left_bit, right_bit) in izip!(out_bits, left_bits, right_bits) {
                builder.assert_eq(out_bit, left_bit.into().xor(&right_bit.into()));
            }
        }
        // outputs[2], outputs[3] = the new chaining value: h xor outputs[0..2]
        for (out_bits, left_bits, right_bits) in izip!(local.outputs[2], local.chaining_values[0], local.outputs[0]) {
            for (out_bit, left_bit, right_bit) in izip!(out_bits, left_bits, right_bits) {
                builder.assert_eq(out_bit, left_bit.into().xor(&right_bit.into()));
            }
        }
        for (out_bits, left_bits, right_bits) in izip!(local.outputs[3], local.chaining_values[1], local.outputs[1]) {
            for (out_bit, left_bit, right_bit) in izip!(out_bits, left_bits, right_bits) {
                builder.assert_eq(out_bit, left_bit.into().xor(&right_bit.into()));
            }
        }
    }
}
