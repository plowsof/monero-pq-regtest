//! Field multiplication r = a b mod m, one a row. The migration table asks for each of its products on the
//! "fieldmul" bus with (modulus, a, b, r); this table checks each with the columns a product used to take in that
//! table's row, so a migration row holds 32 columns a product instead of 258 and their byte checks.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::ByteCounts;
use crate::field25519::{self, Modulus, LIMBS, MUL_COLS};

pub const BUS: &str = "fieldmul";
/// The moduli a product may use; a request names one by its place here.
pub const MODULI: [Modulus; 4] = [field25519::P, field25519::L, field25519::SECP_P, field25519::SECP_N];
const A: usize = 0;
const B: usize = LIMBS;
const MUL: usize = 2 * LIMBS;
/// One flag a modulus: the row's modulus, none on a padding row.
const SEL: usize = MUL + MUL_COLS;
pub const WIDTH: usize = SEL + MODULI.len();

/// A product to check: the modulus's place in `MODULI`, and the inputs' limbs.
#[derive(Clone, Debug)]
pub struct Job {
    pub m: usize,
    pub a: Vec<i64>,
    pub b: Vec<i64>,
}

pub fn modulus_index(m: &Modulus) -> usize {
    MODULI.iter().position(|x| x.0 == m.0).expect("a modulus of the field multiplication table")
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FieldMul;

impl<F: Field> BaseAir<F> for FieldMul {
    fn width(&self) -> usize {
        WIDTH
    }
    /// no constraint reads the next row
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for FieldMul {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let x = |i: usize| -> AB::Expr { row[i].into() };
        let sel: Vec<AB::Expr> = (0..MODULI.len()).map(|k| x(SEL + k)).collect();
        let mut used = AB::Expr::ZERO;
        for s in &sel {
            builder.assert_bool(s.clone());
            used += s.clone();
        }
        builder.assert_bool(used.clone());
        // the modulus's limbs: zero on a padding row, where a = b = r = 0 holds
        let pl: Vec<AB::Expr> = (0..LIMBS)
            .map(|i| sel.iter().zip(&MODULI).fold(AB::Expr::ZERO, |acc, (s, m)| acc + s.clone() * AB::Expr::from_i64(m.0[i])))
            .collect();
        let a: Vec<AB::Expr> = (A..B).map(x).collect();
        let b: Vec<AB::Expr> = (B..MUL).map(x).collect();
        let r = field25519::eval_mul_limbs(builder, &pl, &a, &b, &row[MUL..SEL]);
        let id = sel.iter().enumerate().fold(AB::Expr::ZERO, |acc, (k, s)| acc + s.clone() * AB::Expr::from_usize(k));
        let msg: Vec<AB::Expr> = core::iter::once(id).chain(a).chain(b).chain(r).collect();
        builder.push_interaction(BUS, msg, Count::bounded(used, 1));
    }
}

/// The table's trace: the products, then padding rows (a = b = 0, no modulus), at least `min_rows` rows.
pub fn trace<F: Field>(jobs: &[Job], min_rows: usize, counts: &mut ByteCounts) -> RowMajorMatrix<F> {
    let rows = jobs.len().max(min_rows).next_power_of_two();
    let mut v = F::zero_vec(rows * WIDTH);
    let zero = vec![0i64; LIMBS];
    for (r, row) in v.chunks_mut(WIDTH).enumerate() {
        let (m, a, b, on) = match jobs.get(r) {
            Some(j) => (j.m, &j.a, &j.b, true),
            None => (0, &zero, &zero, false),
        };
        for i in 0..LIMBS {
            row[A + i] = F::from_i64(a[i]);
            row[B + i] = F::from_i64(b[i]);
        }
        field25519::mul_witness_mod(&MODULI[m], a, b, &mut row[MUL..SEL], counts);
        if on {
            row[SEL + m] = F::ONE;
        }
    }
    RowMajorMatrix::new(v, WIDTH)
}
