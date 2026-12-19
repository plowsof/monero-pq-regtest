//! BLAKE2s H(tag; a, b, c), the transfer proof's hash, one compression a row: Plonky3-style BLAKE2s compression
//! (pq-blake2s-air) with its chaining value fixed to IV xor the parameter block (salt (tag, c0), personalization
//! (c1, c2)) and its counter to one final 64-byte block. Takes (tag, c0, c1, c2, a, b, digest) on the "blake2s"
//! bus, every 32-bit word as two 16-bit halves, low first.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use pq_blake2s_air::rows::{PARAM0, TF};
use pq_blake2s_air::{generate_trace_rows_for_perm, iv, Blake2sAir, Blake2sCols, NUM_BLAKE2S_COLS};

pub const BUS: &str = "blake2s";
const ACTIVE: usize = NUM_BLAKE2S_COLS;
pub const WIDTH: usize = ACTIVE + 1;

#[derive(Clone, Copy, Debug, Default)]
pub struct Blake2s;

impl<F> BaseAir<F> for Blake2s {
    fn width(&self) -> usize {
        WIDTH
    }
}

fn halves<AB: AirBuilder>(bits: &[AB::Var], flip: u32) -> [AB::Expr; 2] {
    // the word's bits, each flipped where `flip` has a 1, as two 16-bit numbers
    core::array::from_fn(|h| {
        (0..16).fold(AB::Expr::ZERO, |acc, i| {
            let k = 16 * h + i;
            let b: AB::Expr = bits[k].into();
            let b = if (flip >> k) & 1 == 1 { AB::Expr::ONE - b } else { b };
            acc + b * AB::Expr::from_u32(1 << i)
        })
    })
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Blake2s {
    fn eval(&self, builder: &mut AB) {
        let row: Vec<AB::Var> = builder.main().current_slice().to_vec();
        let cols: &Blake2sCols<AB::Var> = row[..NUM_BLAKE2S_COLS].borrow();
        Blake2sAir {}.eval_compression(builder, cols);
        let active: AB::Expr = row[ACTIVE].into();
        builder.assert_bool(active.clone());
        let word = |w: usize| -> &[AB::Var; 32] { &cols.chaining_values[w / 4][w % 4] };
        // h[0..4] = IV[0..4] xor (PARAM0, 0, 0, 0); counter and flags fixed
        for w in 0..4 {
            let want = iv(w) ^ if w == 0 { PARAM0 } else { 0 };
            for k in 0..32 {
                builder.assert_eq(word(w)[k], AB::Expr::from_u32((want >> k) & 1));
            }
        }
        for (i, &t) in TF.iter().enumerate() {
            for k in 0..32 {
                builder.assert_eq(cols.counter_flags[i][k], AB::Expr::from_u32((t >> k) & 1));
            }
        }
        let mut msg: Vec<AB::Expr> = vec![];
        // tag, c0, c1, c2 = h[4..8] xor IV[4..8]
        for w in 4..8 {
            msg.extend(halves::<AB>(word(w), iv(w)));
        }
        for i in 0..16 {
            msg.extend(halves::<AB>(&cols.inputs[i], 0));
        }
        for i in 0..8 {
            msg.extend(halves::<AB>(&cols.outputs[2 + i / 4][i % 4], 0));
        }
        builder.push_interaction(BUS, msg, Count::bounded(active, 1));
    }
}

/// One H(tag; a, b, c) to prove, words little-endian as the relation uses them.
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub tag: u32,
    pub c: [u32; 3],
    pub a: [u32; 8],
    pub b: [u32; 8],
}

/// The trace (at least `min_rows` rows) and each job's digest.
pub fn trace<F: PrimeField64>(jobs: &[Job], min_rows: usize) -> (RowMajorMatrix<F>, Vec<[u32; 8]>) {
    let rows = jobs.len().max(min_rows).next_power_of_two();
    let mut v = F::zero_vec(rows * WIDTH);
    let mut digests = vec![];
    for (r, row) in v.chunks_mut(WIDTH).enumerate() {
        let (job, active) = match jobs.get(r) {
            Some(j) => (*j, true),
            None => (Job { tag: 0, c: [0; 3], a: [0; 8], b: [0; 8] }, false),
        };
        let mut h: [u32; 8] = core::array::from_fn(iv);
        h[0] ^= PARAM0;
        h[4] ^= job.tag;
        h[5] ^= job.c[0];
        h[6] ^= job.c[1];
        h[7] ^= job.c[2];
        let m: [u32; 16] = core::array::from_fn(|i| if i < 8 { job.a[i] } else { job.b[i - 8] });
        let cols: &mut Blake2sCols<F> = core::borrow::BorrowMut::borrow_mut(&mut row[..NUM_BLAKE2S_COLS]);
        generate_trace_rows_for_perm(cols, (m, h, TF));
        row[ACTIVE] = F::from_bool(active);
        if active {
            digests.push(pq_blake2s_air::compress(&m, &h, TF));
        }
    }
    (RowMajorMatrix::new(v, WIDTH), digests)
}

/// A job's message on the bus.
pub fn message<F: Field>(job: &Job, digest: &[u32; 8]) -> Vec<F> {
    let mut words = vec![job.tag, job.c[0], job.c[1], job.c[2]];
    words.extend_from_slice(&job.a);
    words.extend_from_slice(&job.b);
    words.extend_from_slice(digest);
    words.iter().flat_map(|w| [F::from_u32(w & 0xffff), F::from_u32(w >> 16)]).collect()
}
