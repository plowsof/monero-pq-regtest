use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_batch_stark::{prove_batch, verify_batch, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use rand::RngExt;

use crate::bytes::{self, ByteCounts, ByteTable};
use crate::config::{config_with, F};
use crate::field25519::{self, LIMBS, MUL_COLS};

/// A test table: one multiplication a b mod p a row, a and b sent to the byte table too.
#[derive(Clone, Copy)]
struct MulTest;

const W: usize = 2 * LIMBS + MUL_COLS;

impl<F: Field> BaseAir<F> for MulTest {
    fn width(&self) -> usize {
        W
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for MulTest {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let a: Vec<AB::Expr> = row[..LIMBS].iter().map(|&v| v.into()).collect();
        let b: Vec<AB::Expr> = row[LIMBS..2 * LIMBS].iter().map(|&v| v.into()).collect();
        let ab: Vec<AB::Expr> = a.iter().chain(&b).cloned().collect();
        bytes::send(builder, &ab);
        field25519::eval_mul(builder, &a, &b, &row[2 * LIMBS..]);
    }
}

#[derive(Clone, Copy)]
enum Table {
    Bytes(ByteTable),
    Mul(MulTest),
}

impl<F: Field> BaseAir<F> for Table {
    fn width(&self) -> usize {
        match self {
            Table::Bytes(t) => <ByteTable as BaseAir<F>>::width(t),
            Table::Mul(t) => <MulTest as BaseAir<F>>::width(t),
        }
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Table::Bytes(t) => t.preprocessed_trace(),
            Table::Mul(_) => None,
        }
    }
    fn preprocessed_width(&self) -> usize {
        match self {
            Table::Bytes(t) => <ByteTable as BaseAir<F>>::preprocessed_width(t),
            Table::Mul(_) => 0,
        }
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Table::Bytes(t) => t.eval(builder),
            Table::Mul(t) => t.eval(builder),
        }
    }
}

fn mul_trace(pairs: &[([u8; 32], [u8; 32])], counts: &mut ByteCounts) -> RowMajorMatrix<F> {
    let mut v = F::zero_vec(pairs.len() * W);
    for (row, (a, b)) in v.chunks_mut(W).zip(pairs) {
        for i in 0..LIMBS {
            row[i] = F::from_u8(a[i]);
            row[LIMBS + i] = F::from_u8(b[i]);
        }
        counts.add(a);
        counts.add(b);
        field25519::mul_witness(a, b, &mut row[2 * LIMBS..], counts);
    }
    RowMajorMatrix::new(v, W)
}

fn prove_muls(pairs: &[([u8; 32], [u8; 32])], queries: usize) -> Result<(), String> {
    let config = config_with(queries);
    let mut counts = ByteCounts::default();
    let mul = mul_trace(pairs, &mut counts);
    let byte_trace = counts.trace::<F>();
    let tables = [Table::Bytes(ByteTable), Table::Mul(MulTest)];
    let traces = [byte_trace, mul];
    let instances: Vec<_> = tables.iter().zip(&traces).map(|(air, trace)| StarkInstance { air, trace, public_values: vec![] }).collect();
    let data = ProverData::from_instances(&config, &instances).map_err(|e| format!("{e:?}"))?;
    let start = std::time::Instant::now();
    let proof = prove_batch(&config, &instances, &data).map_err(|e| format!("{e:?}"))?;
    let prove = start.elapsed();
    verify_batch(&config, &tables, &proof, &[vec![], vec![]], &data.common).map_err(|e| format!("{e:?}"))?;
    println!("{} multiplications: proved in {prove:?}", pairs.len());
    Ok(())
}

fn random_pairs(n: usize) -> Vec<([u8; 32], [u8; 32])> {
    let mut rng = rand::rng();
    (0..n)
        .map(|i| {
            let mut a: [u8; 32] = rng.random();
            let mut b: [u8; 32] = rng.random();
            if i == 0 {
                a = [0xff; 32];
                b = [0xff; 32];
            }
            if i == 1 {
                a = [0; 32];
                b = [0; 32];
            }
            (a, b)
        })
        .collect()
}

#[test]
fn field_muls_prove_and_verify() {
    let pairs = random_pairs(1 << 10);
    prove_muls(&pairs, 4).unwrap();
}

#[test]
fn a_wrong_product_is_refused() {
    let pairs = random_pairs(1 << 6);
    let config = config_with(4);
    let mut counts = ByteCounts::default();
    let mut mul = mul_trace(&pairs, &mut counts);
    // Change one byte of r on row 3: the limb equations no longer hold
    mul.values[3 * W + 2 * LIMBS] += F::ONE;
    let byte_trace = counts.trace::<F>();
    let tables = [Table::Bytes(ByteTable), Table::Mul(MulTest)];
    let traces = [byte_trace, mul];
    let instances: Vec<_> = tables.iter().zip(&traces).map(|(air, trace)| StarkInstance { air, trace, public_values: vec![] }).collect();
    let data = ProverData::from_instances(&config, &instances).unwrap();
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_batch(&config, &instances, &data).ok().map(|proof| verify_batch(&config, &tables, &proof, &[vec![], vec![]], &data.common).is_ok())
    }));
    assert!(!matches!(refused, Ok(Some(true))), "a wrong product verified");
}
