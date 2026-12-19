//! The byte table: every pair (x, y) of bytes once, in a fixed (preprocessed) trace, and how many times each pair
//! was asked for. Other tables check that a value is a byte by sending it on the "byte2" bus, two at a time.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

pub const BUS: &str = "byte2";
pub const ROWS: usize = 1 << 16;

#[derive(Clone, Copy, Debug, Default)]
pub struct ByteTable;

impl<F: Field> BaseAir<F> for ByteTable {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = F::zero_vec(ROWS * 2);
        for i in 0..ROWS {
            v[2 * i] = F::from_u64((i & 0xff) as u64);
            v[2 * i + 1] = F::from_u64((i >> 8) as u64);
        }
        Some(RowMajorMatrix::new(v, 2))
    }
    fn preprocessed_width(&self) -> usize {
        2
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for ByteTable {
    fn eval(&self, builder: &mut AB) {
        let pre = builder.preprocessed();
        let x = pre.current(0).unwrap();
        let y = pre.current(1).unwrap();
        let m = builder.main().current(0).unwrap();
        builder.push_interaction(BUS, [x.into(), y.into()], Count::provided(-m.into()));
    }
}

/// Counts the pairs other tables ask for; becomes the table's trace.
#[derive(Clone)]
pub struct ByteCounts(pub Vec<u32>);

impl Default for ByteCounts {
    fn default() -> Self {
        Self(vec![0; ROWS])
    }
}

impl ByteCounts {
    /// Records the bytes `b` as a table sends them: in pairs, the last one alone with 0.
    pub fn add(&mut self, b: &[u8]) {
        for pair in b.chunks(2) {
            let y = if pair.len() == 2 { pair[1] } else { 0 };
            self.0[pair[0] as usize | (y as usize) << 8] += 1;
        }
    }
    pub fn trace<F: Field>(&self) -> RowMajorMatrix<F> {
        RowMajorMatrix::new(self.0.iter().map(|&m| F::from_u64(m as u64)).collect(), 1)
    }
}

/// Sends `values` (each must be a byte) on the bus, two per message.
pub fn send<AB: InteractionBuilder>(builder: &mut AB, values: &[AB::Expr]) {
    for pair in values.chunks(2) {
        let y = if pair.len() == 2 { pair[1].clone() } else { AB::Expr::ZERO };
        builder.push_interaction(BUS, [pair[0].clone(), y], 1);
    }
}

pub const XOR_BUS: &str = "xor";

/// The XOR table: every (x, y, x ^ y) for bytes x and y once, and how many times each was asked for.
#[derive(Clone, Copy, Debug, Default)]
pub struct XorTable;

impl<F: Field> BaseAir<F> for XorTable {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = F::zero_vec(ROWS * 3);
        for i in 0..ROWS {
            let (x, y) = (i & 0xff, i >> 8);
            v[3 * i] = F::from_u64(x as u64);
            v[3 * i + 1] = F::from_u64(y as u64);
            v[3 * i + 2] = F::from_u64((x ^ y) as u64);
        }
        Some(RowMajorMatrix::new(v, 3))
    }
    fn preprocessed_width(&self) -> usize {
        3
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for XorTable {
    fn eval(&self, builder: &mut AB) {
        let pre = builder.preprocessed();
        let (x, y, z) = (pre.current(0).unwrap(), pre.current(1).unwrap(), pre.current(2).unwrap());
        let m = builder.main().current(0).unwrap();
        builder.push_interaction(XOR_BUS, [x.into(), y.into(), z.into()], Count::provided(-m.into()));
    }
}

/// Counts the XORs other tables ask for.
#[derive(Clone)]
pub struct XorCounts(pub Vec<u32>);

impl Default for XorCounts {
    fn default() -> Self {
        Self(vec![0; ROWS])
    }
}

impl XorCounts {
    pub fn add(&mut self, x: u8, y: u8) {
        self.0[x as usize | (y as usize) << 8] += 1;
    }
    pub fn trace<F: Field>(&self) -> RowMajorMatrix<F> {
        RowMajorMatrix::new(self.0.iter().map(|&m| F::from_u64(m as u64)).collect(), 1)
    }
}
