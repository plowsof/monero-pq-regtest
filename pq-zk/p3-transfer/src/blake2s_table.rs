//! A table of BLAKE2s compressions and nothing else: the bulk of what a block proof does to check a transaction
//! proof made with BLAKE2s commitments. Each hash takes `ROWS_PER_HASH` rows (pq_blake2s_air::rows).

use core::borrow::{Borrow, BorrowMut};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use pq_blake2s_air::rows::{eval_row, fill_hash, fill_padding, next_row_columns, selectors_vec, RowCols, RowSelectors, NUM_ROW_COLS, NUM_SELECTORS, ROWS_PER_HASH};

use crate::F;

pub struct Blake2sTableAir {
    pub hashes: usize,
    pub log_rows: usize,
}

impl Blake2sTableAir {
    pub fn new(hashes: usize) -> Self {
        Self { hashes, log_rows: (hashes * ROWS_PER_HASH).next_power_of_two().trailing_zeros() as usize }
    }
    pub fn rows(&self) -> usize {
        1 << self.log_rows
    }

    /// A trace hashing `hashes` messages made from a seed.
    pub fn trace(&self, seed: u32) -> RowMajorMatrix<F> {
        let mut v = F::zero_vec(self.rows() * NUM_ROW_COLS);
        let mut chunks: Vec<&mut [F]> = v.chunks_mut(NUM_ROW_COLS).collect();
        let mut x = seed.wrapping_mul(0x9e37_79b9) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for h in 0..self.hashes {
            let m: [u32; 16] = core::array::from_fn(|_| next());
            let p = [next(), next(), 0, 0];
            let mut cols: Vec<&mut RowCols<F>> =
                chunks[h * ROWS_PER_HASH..(h + 1) * ROWS_PER_HASH].iter_mut().map(|c| (&mut **c).borrow_mut()).collect();
            fill_hash(&mut cols, &m, p);
        }
        for c in chunks[self.hashes * ROWS_PER_HASH..].iter_mut() {
            fill_padding((&mut **c).borrow_mut());
        }
        RowMajorMatrix::new(v, NUM_ROW_COLS)
    }
}

impl BaseAir<F> for Blake2sTableAir {
    fn width(&self) -> usize {
        NUM_ROW_COLS
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = F::zero_vec(self.rows() * NUM_SELECTORS);
        for row in 0..self.rows() {
            let r = (row < self.hashes * ROWS_PER_HASH).then_some(row % ROWS_PER_HASH);
            for (c, x) in selectors_vec(r).iter().enumerate() {
                v[row * NUM_SELECTORS + c] = F::from_u32(*x);
            }
        }
        Some(RowMajorMatrix::new(v, NUM_SELECTORS))
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        next_row_columns()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Blake2sTableAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l: Vec<AB::Var> = main.current_slice().to_vec();
        let n: Vec<AB::Var> = main.next_slice().to_vec();
        let pre = builder.preprocessed().clone();
        let s: Vec<AB::Expr> = pre.current_slice().iter().map(|&x| x.into()).collect();
        let local: &RowCols<AB::Var> = l[..].borrow();
        let next: &RowCols<AB::Var> = n[..].borrow();
        eval_row(builder, local, next, &RowSelectors::from_slice(&s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_of_hashes_satisfies_the_constraints() {
        let air = Blake2sTableAir::new(5);
        p3_air::check_constraints(&air, &air.trace(1), &[]);
    }
}
