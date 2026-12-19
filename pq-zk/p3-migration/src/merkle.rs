//! Merkle paths in the tree of legacy outputs: node = Keccak(left || right), 32 levels, a block of 32 rows a path.
//! Each row hashes its node with the sibling, in the order its bit says, through the "keccak" bus; the next row
//! carries the result up. The last row of an active block sends (leaf, root) on the "merkle" bus.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::keccak::{self, RATE};

pub const BUS: &str = "merkle";
pub const DEPTH: usize = 32;

const NODE: usize = 0;
const SIB: usize = NODE + 32;
const OUT: usize = SIB + 32;
const LEAF: usize = OUT + 32;
const BIT: usize = LEAF + 32;
const ACTIVE: usize = BIT + 1;
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
pub const WIDTH: usize = LAST + 1;

#[derive(Clone, Debug)]
pub struct Merkle<F> {
    periodic: Vec<Vec<F>>,
}

impl<F: Field> Default for Merkle<F> {
    fn default() -> Self {
        Self { periodic: vec![(0..DEPTH).map(|r| F::from_bool(r == 0)).collect(), (0..DEPTH).map(|r| F::from_bool(r == DEPTH - 1)).collect()] }
    }
}

impl<F: Field> BaseAir<F> for Merkle<F> {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        2
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Merkle<AB::F>
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        builder.assert_eq(local[FIRST], per[0].clone());
        builder.assert_eq(local[LAST], per[1].clone());
        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());
        builder.assert_bool(local[ACTIVE]);

        let mut block: Vec<AB::Expr> = Vec::with_capacity(RATE + 32);
        for i in 0..32 {
            let (n, s): (AB::Expr, AB::Expr) = (local[NODE + i].into(), local[SIB + i].into());
            block.push(n.clone() + bit.clone() * (s.clone() - n.clone()));
        }
        for i in 0..32 {
            let (n, s): (AB::Expr, AB::Expr) = (local[NODE + i].into(), local[SIB + i].into());
            block.push(s.clone() + bit.clone() * (n - s));
        }
        let pad = keccak::pad(&[0u8; 64]);
        block.extend(pad[64..].iter().map(|&b| AB::Expr::from_u8(b)));
        block.extend(local[OUT..LEAF].iter().map(|&v| v.into()));
        builder.push_interaction(keccak::BUS, block, Count::bounded(-AB::Expr::from(local[ACTIVE]), 1));

        let first: AB::Expr = local[FIRST].into();
        for i in 0..32 {
            builder.assert_zero(first.clone() * (local[NODE + i].into() - local[LEAF + i].into()));
        }
        {
            let mut t = builder.when_transition();
            let mut t = t.when(AB::Expr::ONE - local[LAST].into());
            for i in 0..32 {
                t.assert_eq(next[NODE + i], local[OUT + i]);
                t.assert_eq(next[LEAF + i], local[LEAF + i]);
            }
            t.assert_eq(next[ACTIVE], local[ACTIVE]);
        }
        let msg: Vec<AB::Expr> = local[LEAF..BIT].iter().chain(&local[OUT..LEAF]).map(|&v| v.into()).collect();
        builder.push_interaction(BUS, msg, Count::bounded(AB::Expr::from(local[LAST]) * local[ACTIVE].into(), 1));
    }
}

/// A path to prove: the leaf, its index and the siblings from the bottom.
#[derive(Clone, Debug)]
pub struct Path {
    pub leaf: [u8; 32],
    pub index: u64,
    pub siblings: Vec<[u8; 32]>,
}

/// The trace (at least `min_rows` rows), the Keccak blocks it asks for, and each path's root.
pub fn trace<F: Field>(paths: &[Path], min_rows: usize) -> (RowMajorMatrix<F>, Vec<[u8; RATE]>, Vec<[u8; 32]>) {
    let blocks_n = paths.len().max(min_rows.div_ceil(DEPTH)).next_power_of_two();
    let mut v = F::zero_vec(blocks_n * DEPTH * WIDTH);
    let mut blocks = vec![];
    let mut roots = vec![];
    for (b, chunk) in v.chunks_mut(DEPTH * WIDTH).enumerate() {
        let (path, active) = match paths.get(b) {
            Some(p) => (p.clone(), true),
            None => (Path { leaf: [0; 32], index: 0, siblings: vec![[0; 32]; DEPTH] }, false),
        };
        assert_eq!(path.siblings.len(), DEPTH);
        let mut node = path.leaf;
        for (r, row) in chunk.chunks_mut(WIDTH).enumerate() {
            let bit = (path.index >> r) & 1 == 1;
            let sib = path.siblings[r];
            let (l, rr) = if bit { (sib, node) } else { (node, sib) };
            let block = keccak::pad(&[l, rr].concat());
            let (_, out) = keccak::hash_block(&block);
            let set = |row: &mut [F], at: usize, v: &[u8]| v.iter().enumerate().for_each(|(i, &x)| row[at + i] = F::from_u8(x));
            set(row, NODE, &node);
            set(row, SIB, &sib);
            set(row, OUT, &out);
            set(row, LEAF, &path.leaf);
            row[BIT] = F::from_bool(bit);
            row[ACTIVE] = F::from_bool(active);
            row[FIRST] = F::from_bool(r == 0);
            row[LAST] = F::from_bool(r == DEPTH - 1);
            if active {
                blocks.push(block);
            }
            node = out;
        }
        if active {
            roots.push(node);
        }
    }
    (RowMajorMatrix::new(v, WIDTH), blocks, roots)
}
