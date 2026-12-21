//! The kernels' LDEs equal Plonky3's, word for word (on the CPU without the cuda feature, on the GPU with it).
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

#[test]
fn coset_ldes_match_the_cpu() {
    pq_gpu_lde::set_min_words(1);
    for (log_h, width, added) in [(4, 3, 1), (10, 7, 1), (12, 33, 2), (14, 5, 3)] {
        let h = 1usize << log_h;
        let values: Vec<F> = (0..h * width).map(|i| F::from_u64((i as u64).wrapping_mul(0x9e37_79b9) ^ 0x5555)).collect();
        let m = RowMajorMatrix::new(values, width);
        let shift = F::from_u32(7);
        pq_gpu_lde::disable();
        let cpu = Radix2DitParallel::<F>::default().coset_lde_batch(m.clone(), added, shift).to_row_major_matrix();
        pq_gpu_lde::enable();
        let dev = Radix2DitParallel::<F>::default().coset_lde_batch(m, added, shift).to_row_major_matrix();
        pq_gpu_lde::disable();
        assert_eq!(cpu.values, dev.values, "2^{log_h} rows, {width} columns, {added} added bits");
    }
    let (calls, fallbacks, _) = pq_gpu_lde::stats();
    assert_eq!((calls, fallbacks), (4, 0));
}
