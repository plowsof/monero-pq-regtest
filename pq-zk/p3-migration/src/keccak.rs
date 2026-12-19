//! Keccak-256 (Monero's Keccak, padding 0x01 .. 0x80) for single 136-byte blocks.
//!
//! `KeccakPerm` is Plonky3's Keccak-f[1600] AIR (24 rows a permutation); the last row of each permutation in use
//! sends its input and output state on the "keccakf" bus, 100 limbs of 16 bits each, limb k holding state bytes
//! 2k and 2k + 1.
//!
//! `Hasher` takes (block, digest) messages on the "keccak" bus, 136 block bytes with the padding already in them
//! and 32 digest bytes, and asks `KeccakPerm` for the permutation of the block, its capacity zero.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_keccak_air::{generate_trace_rows, KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts};

pub const PERM_BUS: &str = "keccakf";
pub const BUS: &str = "keccak";
pub const RATE: usize = 136;
pub const STATE_LIMBS: usize = 100;

#[derive(Clone, Copy, Debug, Default)]
pub struct KeccakPerm;

impl<F> BaseAir<F> for KeccakPerm {
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for KeccakPerm {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(builder);
        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let cols: &KeccakCols<AB::Var> = row[..].borrow();
        let mut msg: Vec<AB::Expr> = Vec::with_capacity(2 * STATE_LIMBS);
        for k in 0..STATE_LIMBS {
            let (lane, limb) = (k / U64_LIMBS, k % U64_LIMBS);
            msg.push(cols.preimage[lane / 5][lane % 5][limb].into());
        }
        for k in 0..STATE_LIMBS {
            let (lane, limb) = (k / U64_LIMBS, k % U64_LIMBS);
            msg.push(cols.a_prime_prime_prime(lane / 5, lane % 5, limb).into());
        }
        builder.push_interaction(PERM_BUS, msg, Count::bounded(cols.export.into(), 1));
    }
}

pub fn lanes(state_bytes: &[u8; 200]) -> [u64; 25] {
    core::array::from_fn(|i| u64::from_le_bytes(state_bytes[8 * i..8 * i + 8].try_into().unwrap()))
}

pub fn state_bytes(lanes: &[u64; 25]) -> [u8; 200] {
    let mut out = [0u8; 200];
    for (i, l) in lanes.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&l.to_le_bytes());
    }
    out
}

pub fn permute(state: &[u64; 25]) -> [u64; 25] {
    let mut s = *state;
    keccak::f1600(&mut s);
    s
}

/// The permutations' trace, each input exported on its last row; at least `min_rows` rows.
pub fn perm_trace<F: PrimeField64>(inputs: &[[u64; 25]], min_rows: usize) -> RowMajorMatrix<F> {
    let mut all = inputs.to_vec();
    while all.len() * NUM_ROUNDS < min_rows {
        all.push([0; 25]);
    }
    let mut t = generate_trace_rows::<F>(all, 0);
    for i in 0..inputs.len() {
        let row = &mut t.values[(i * NUM_ROUNDS + NUM_ROUNDS - 1) * NUM_KECCAK_COLS..(i * NUM_ROUNDS + NUM_ROUNDS) * NUM_KECCAK_COLS];
        let cols: &mut KeccakCols<F> = core::borrow::BorrowMut::borrow_mut(row);
        cols.export = F::ONE;
    }
    t
}

/// Monero's Keccak-256 of a message that fits one block, and that block padded.
pub fn pad(msg: &[u8]) -> [u8; RATE] {
    assert!(msg.len() < RATE);
    let mut b = [0u8; RATE];
    b[..msg.len()].copy_from_slice(msg);
    b[msg.len()] ^= 0x01;
    b[RATE - 1] ^= 0x80;
    b
}

pub fn hash_block(block: &[u8; RATE]) -> ([u64; 25], [u8; 32]) {
    let mut st = [0u8; 200];
    st[..RATE].copy_from_slice(block);
    let input = lanes(&st);
    let out = state_bytes(&permute(&input));
    (input, out[..32].try_into().unwrap())
}

// Hasher columns
const BLOCK: usize = 0;
const DIGEST: usize = BLOCK + RATE;
const OUT: usize = DIGEST + 32;
const ACTIVE: usize = OUT + STATE_LIMBS;
pub const HASHER_WIDTH: usize = ACTIVE + 1;

#[derive(Clone, Copy, Debug, Default)]
pub struct Hasher;

impl<F> BaseAir<F> for Hasher {
    fn width(&self) -> usize {
        HASHER_WIDTH
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Hasher {
    fn eval(&self, builder: &mut AB) {
        let row: Vec<AB::Var> = builder.main().current_slice().to_vec();
        let e = |r: core::ops::Range<usize>| -> Vec<AB::Expr> { row[r].iter().map(|&v| v.into()).collect() };
        let active: AB::Expr = row[ACTIVE].into();
        builder.assert_bool(active.clone());
        // block and digest bytes; the output's first 16 limbs are the digest
        bytes::send(builder, &e(BLOCK..OUT));
        for k in 0..16 {
            builder.assert_eq(row[OUT + k], row[DIGEST + 2 * k].into() + row[DIGEST + 2 * k + 1].into() * AB::Expr::from_u32(256));
        }
        let mut msg: Vec<AB::Expr> = (0..RATE / 2).map(|k| row[BLOCK + 2 * k].into() + row[BLOCK + 2 * k + 1].into() * AB::Expr::from_u32(256)).collect();
        msg.resize(STATE_LIMBS, AB::Expr::ZERO);
        msg.extend(e(OUT..ACTIVE));
        builder.push_interaction(PERM_BUS, msg, Count::bounded(-active.clone(), 1));
        builder.push_interaction(BUS, e(BLOCK..OUT), Count::bounded(active, 1));
    }
}

/// The hasher's trace for `blocks` (at least `min_rows` rows) and the permutation inputs it asks for.
pub fn hasher_trace<F: Field>(blocks: &[[u8; RATE]], min_rows: usize, counts: &mut ByteCounts) -> (RowMajorMatrix<F>, Vec<[u64; 25]>, Vec<[u8; 32]>) {
    let rows = blocks.len().max(min_rows).next_power_of_two();
    let mut v = F::zero_vec(rows * HASHER_WIDTH);
    let mut inputs = vec![];
    let mut digests = vec![];
    for (r, row) in v.chunks_mut(HASHER_WIDTH).enumerate() {
        let (block, active) = match blocks.get(r) {
            Some(b) => (*b, true),
            None => ([0u8; RATE], false),
        };
        let (input, digest) = hash_block(&block);
        let out = permute(&input);
        let out_bytes = state_bytes(&out);
        for i in 0..RATE {
            row[BLOCK + i] = F::from_u8(block[i]);
        }
        for i in 0..32 {
            row[DIGEST + i] = F::from_u8(digest[i]);
        }
        for k in 0..STATE_LIMBS {
            row[OUT + k] = F::from_u32(out_bytes[2 * k] as u32 | (out_bytes[2 * k + 1] as u32) << 8);
        }
        row[ACTIVE] = F::from_bool(active);
        let mut sent = block.to_vec();
        sent.extend_from_slice(&digest);
        counts.add(&sent);
        if active {
            inputs.push(input);
            digests.push(digest);
        }
    }
    (RowMajorMatrix::new(v, HASHER_WIDTH), inputs, digests)
}
