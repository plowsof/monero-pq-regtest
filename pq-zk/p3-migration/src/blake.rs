//! BLAKE2s H(tag; a, b, c), the transfer proof's hash, half a round a row (pq-blake2s-air's row layout): salt
//! (tag, c0), personalization (c1, c2), one final 64-byte block. Takes (tag, c0, c1, c2, a, b, digest) on the "blake2s"
//! bus, every 32-bit word as two 16-bit halves, low first.

use core::borrow::{Borrow, BorrowMut};

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use pq_blake2s_air::rows::{
    digest_limb, eval_row, fill_hash, fill_padding, next_row_columns, selectors_vec, RowCols, RowSelectors, NUM_ROW_COLS, NUM_SELECTORS,
    ROWS_PER_HASH, SEL_LAST,
};

pub const BUS: &str = "blake2s";
const ACTIVE: usize = NUM_ROW_COLS;
pub const WIDTH: usize = ACTIVE + 1;

/// `hashes` compressions, `ROWS_PER_HASH` rows each (half a round a row), in a table of `rows` rows.
#[derive(Clone, Copy, Debug)]
pub struct Blake2s {
    pub hashes: usize,
    pub rows: usize,
}

impl Blake2s {
    pub fn new(hashes: usize, min_rows: usize) -> Self {
        Self { hashes, rows: (hashes * ROWS_PER_HASH).max(min_rows).next_power_of_two() }
    }
}

impl<F: Field> BaseAir<F> for Blake2s {
    fn width(&self) -> usize {
        WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = F::zero_vec(self.rows * NUM_SELECTORS);
        for row in 0..self.rows {
            let r = (row < self.hashes * ROWS_PER_HASH).then_some(row % ROWS_PER_HASH);
            for (c, x) in selectors_vec(r).iter().enumerate() {
                v[row * NUM_SELECTORS + c] = F::from_u32(*x);
            }
        }
        Some(RowMajorMatrix::new(v, NUM_SELECTORS))
    }
    fn preprocessed_width(&self) -> usize {
        NUM_SELECTORS
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        next_row_columns()
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Blake2s {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l: Vec<AB::Var> = main.current_slice().to_vec();
        let n: Vec<AB::Var> = main.next_slice().to_vec();
        let s: Vec<AB::Expr> = builder.preprocessed().current_slice().iter().map(|&x| x.into()).collect();
        let local: &RowCols<AB::Var> = l[..NUM_ROW_COLS].borrow();
        let next: &RowCols<AB::Var> = n[..NUM_ROW_COLS].borrow();
        eval_row(builder, local, next, &RowSelectors::from_slice(&s));
        let active: AB::Expr = l[ACTIVE].into();
        builder.assert_bool(active.clone());
        // on a hash's last row: (tag, c0, c1, c2, a, b, digest)
        let mut msg: Vec<AB::Expr> = vec![];
        for w in 0..4 {
            msg.extend(local.p[w].iter().map(|&v| v.into()));
        }
        for w in 0..16 {
            msg.extend(local.m[w].iter().map(|&v| v.into()));
        }
        for i in 0..16 {
            msg.push(digest_limb::<AB>(local, i));
        }
        builder.push_interaction(BUS, msg, Count::bounded(s[SEL_LAST].clone() * active, 1));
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

/// The trace of `table` for `jobs` and each job's digest.
pub fn trace<F: PrimeField64>(table: &Blake2s, jobs: &[Job]) -> (RowMajorMatrix<F>, Vec<[u32; 8]>) {
    assert_eq!(jobs.len(), table.hashes);
    let mut v = F::zero_vec(table.rows * WIDTH);
    let mut chunks: Vec<&mut [F]> = v.chunks_mut(WIDTH).collect();
    let mut digests = vec![];
    for (h, job) in jobs.iter().enumerate() {
        let m: [u32; 16] = core::array::from_fn(|i| if i < 8 { job.a[i] } else { job.b[i - 8] });
        let p = [job.tag, job.c[0], job.c[1], job.c[2]];
        let rows = &mut chunks[h * ROWS_PER_HASH..(h + 1) * ROWS_PER_HASH];
        for r in rows.iter_mut() {
            r[ACTIVE] = F::ONE;
        }
        let mut cols: Vec<&mut RowCols<F>> = rows.iter_mut().map(|c| (&mut c[..NUM_ROW_COLS]).borrow_mut()).collect();
        digests.push(fill_hash(&mut cols, &m, p));
    }
    for c in chunks[table.hashes * ROWS_PER_HASH..].iter_mut() {
        fill_padding((&mut c[..NUM_ROW_COLS]).borrow_mut());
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
