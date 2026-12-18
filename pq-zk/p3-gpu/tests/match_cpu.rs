//! Every kernel result must equal Plonky3's CPU result exactly. Without the cuda feature the kernels
//! run on the CPU; with it, on the GPU (run there with `cargo test --release --features cuda`).

use std::sync::Mutex;

use p3_commit::Mmcs;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{default_koalabear_poseidon2_24, KoalaBear};
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, Permutation, TruncatedPermutation};
use pq_p3_gpu::{Compress24, Hash24};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type F = KoalaBear;
type P = <F as Field>::Packing;

// The hooks are global: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn rand_mat(rng: &mut StdRng, h: usize, w: usize) -> RowMajorMatrix<F> {
    RowMajorMatrix::new((0..h * w).map(|_| rng.random()).collect(), w)
}

#[test]
fn permutation_matches() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let perm = default_koalabear_poseidon2_24();
    let mut rng = StdRng::seed_from_u64(1);
    let mut states: Vec<[F; 24]> = (0..50).map(|_| core::array::from_fn(|_| rng.random())).collect();
    states.push([F::ZERO; 24]);
    let want: Vec<_> = states.iter().map(|s| perm.permute(*s)).collect();
    pq_p3_gpu::permute_batch(&mut states);
    assert!(states == want, "Poseidon2-24 differs");
}

#[test]
fn lde_matches() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let dft = Radix2DitParallel::<F>::default();
    let mut rng = StdRng::seed_from_u64(2);
    for &(log_h, w, added) in &[(0, 3, 1), (1, 1, 1), (3, 5, 1), (5, 7, 2), (8, 3, 3), (10, 2, 1), (6, 40, 2), (12, 3, 2), (13, 2, 1), (11, 3, 5)] {
        let mat = rand_mat(&mut rng, 1 << log_h, w);
        let shift = F::GENERATOR;
        pq_p3_gpu::disable();
        let cpu = dft.coset_lde_batch(mat.clone(), added, shift).bit_reverse_rows();
        let before = pq_p3_gpu::calls().0;
        pq_p3_gpu::enable();
        let gpu = dft.coset_lde_batch(mat, added, shift).bit_reverse_rows();
        pq_p3_gpu::disable();
        assert!(pq_p3_gpu::calls().0 > before, "the hook was not used");
        assert!(cpu.values == gpu.values, "LDE differs at log_h {log_h}, width {w}, added {added}");
    }
}

/// Heights on Plonky3's ladder ceil(max / 2^k), several matrices a height, widths around one rate.
fn tree_inputs(rng: &mut StdRng) -> Vec<Vec<RowMajorMatrix<F>>> {
    let shapes: &[&[(usize, usize)]] = &[
        &[(64, 7)],
        &[(64, 12)],
        &[(64, 24), (64, 5)],
        &[(64, 13), (32, 3), (16, 30), (16, 1), (4, 9)],
        &[(48, 11), (24, 4), (12, 2), (3, 17)],
        &[(1, 5)],
        &[(2, 25), (1, 3)],
        &[(256, 156), (128, 40), (32, 8)],
    ];
    shapes.iter().map(|s| s.iter().map(|&(h, w)| rand_mat(rng, h, w)).collect()).collect()
}

fn check<M: Mmcs<F>>(mmcs_cpu: &M, mmcs_gpu: &M, inputs: Vec<RowMajorMatrix<F>>)
where
    M::Commitment: PartialEq + core::fmt::Debug,
    M::Proof: PartialEq + core::fmt::Debug,
{
    let max_h = inputs.iter().map(|m| m.values.len() / m.width).max().unwrap();
    pq_p3_gpu::disable();
    let (c_cpu, d_cpu) = mmcs_cpu.commit(inputs.clone());
    let before = pq_p3_gpu::calls().1;
    pq_p3_gpu::enable();
    let (c_gpu, d_gpu) = mmcs_gpu.commit(inputs);
    pq_p3_gpu::disable();
    assert!(pq_p3_gpu::calls().1 > before, "the hook was not used");
    assert_eq!(c_cpu, c_gpu, "commitment differs");
    for i in [0, max_h / 3, max_h - 1] {
        let a = mmcs_cpu.open_batch(i, &d_cpu);
        let b = mmcs_gpu.open_batch(i, &d_gpu);
        assert!(a.opened_values == b.opened_values, "opened rows differ at {i}");
        assert_eq!(a.opening_proof, b.opening_proof, "Merkle path differs at {i}");
    }
}

#[test]
fn merkle_matches() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let perm = default_koalabear_poseidon2_24();
    let mut rng = StdRng::seed_from_u64(3);
    for inputs in tree_inputs(&mut rng) {
        for cap in [0, 1] {
            let plain = || MerkleTreeMmcs::<P, P, Hash24, Compress24, 2, 12>::new(
                PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), cap);
            let max_h = inputs.iter().map(|m| m.values.len() / m.width).max().unwrap();
            if max_h >= 2 << cap || cap == 0 {
                check(&plain(), &plain(), inputs.clone());
            }
            // Salted, as the block prover's inner proofs: the same seed both times.
            let salted = || MerkleTreeHidingMmcs::<P, P, Hash24, Compress24, StdRng, 2, 12, 4>::new(
                PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), cap,
                StdRng::seed_from_u64(9));
            if max_h >= 2 << cap || cap == 0 {
                check(&salted(), &salted(), inputs.clone());
            }
        }
    }
}

/// An LDE committed straight after, as the PCS does: the tree must find the LDE's output on the device.
#[test]
fn lde_then_commit_uses_the_device_copy() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let perm = default_koalabear_poseidon2_24();
    let dft = Radix2DitParallel::<F>::default();
    let mut rng = StdRng::seed_from_u64(4);
    let salted = || MerkleTreeHidingMmcs::<P, P, Hash24, Compress24, StdRng, 2, 12, 4>::new(
        PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), 1, StdRng::seed_from_u64(5));
    let evals = vec![rand_mat(&mut rng, 64, 30), rand_mat(&mut rng, 32, 9)];
    let lde = |on: bool| -> Vec<RowMajorMatrix<F>> {
        if on { pq_p3_gpu::enable() } else { pq_p3_gpu::disable() }
        let out = evals.iter().map(|m| dft.coset_lde_batch(m.clone(), 2, F::GENERATOR).bit_reverse_rows().to_row_major_matrix()).collect();
        out
    };
    let cpu = lde(false);
    let (c_cpu, d_cpu) = salted().commit(cpu);
    let hits = pq_p3_gpu::cache_hits();
    let gpu = lde(true);
    let mmcs = salted();
    let (c_gpu, d_gpu) = mmcs.commit(gpu);
    pq_p3_gpu::disable();
    assert_eq!(pq_p3_gpu::cache_hits(), hits + 2, "the tree did not use the LDEs on the device");
    assert_eq!(c_cpu, c_gpu, "commitment differs");
    for i in [0, 77, 255] {
        assert_eq!(salted().open_batch(i, &d_cpu).opening_proof, mmcs.open_batch(i, &d_gpu).opening_proof);
    }
}

/// Extension-field matrices, committed through ExtensionMmcs (read as their base coefficients in place).
#[test]
fn extension_commit_matches() {
    use p3_commit::ExtensionMmcs;
    use p3_field::extension::BinomialExtensionField;
    type EF = BinomialExtensionField<F, 8>;
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let perm = default_koalabear_poseidon2_24();
    let mut rng = StdRng::seed_from_u64(6);
    let inner = || MerkleTreeMmcs::<P, P, Hash24, Compress24, 2, 12>::new(
        PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), 0);
    let mmcs = || ExtensionMmcs::<F, EF, _>::new(inner());
    let mats: Vec<RowMajorMatrix<EF>> = vec![
        RowMajorMatrix::new((0..64 * 2).map(|_| rng.random()).collect(), 2),
        RowMajorMatrix::new((0..32 * 3).map(|_| rng.random()).collect(), 3),
    ];
    pq_p3_gpu::disable();
    let (c_cpu, _) = mmcs().commit(mats.clone());
    let before = pq_p3_gpu::calls().1;
    pq_p3_gpu::enable();
    let (c_gpu, _) = mmcs().commit(mats);
    pq_p3_gpu::disable();
    assert!(pq_p3_gpu::calls().1 > before, "the hook was not used");
    assert_eq!(c_cpu, c_gpu, "extension commitment differs");
}

/// A matrix with no columns still joins its layer (its rows hash to zero).
#[test]
fn empty_width_matrix_matches() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let perm = default_koalabear_poseidon2_24();
    let mut rng = StdRng::seed_from_u64(7);
    let plain = || MerkleTreeMmcs::<P, P, Hash24, Compress24, 2, 12>::new(
        PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), 0);
    let inputs = vec![rand_mat(&mut rng, 64, 5), RowMajorMatrix::new(vec![], 0), rand_mat(&mut rng, 16, 3)];
    let empty_h = |m: &RowMajorMatrix<F>| m.values.len().checked_div(m.width).unwrap_or(0);
    // Plonky3 reads a zero-width matrix as height 0; only test if it accepts the input on the CPU.
    let _ = empty_h;
    pq_p3_gpu::disable();
    let cpu = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| plain().commit(inputs.clone()).0));
    if let Ok(c_cpu) = cpu {
        pq_p3_gpu::enable();
        let c_gpu = plain().commit(inputs).0;
        pq_p3_gpu::disable();
        assert_eq!(c_cpu, c_gpu, "commitment with an empty matrix differs");
    }
}

/// Many threads at once, more than there are slots: each does an LDE and commits its output (so trees find
/// matrices other calls left on the card); every result must still equal the CPU's.
#[test]
fn concurrent_calls_match() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pq_p3_gpu::set_min_words(0);
    let perm = default_koalabear_poseidon2_24();
    let mmcs = MerkleTreeMmcs::<P, P, Hash24, Compress24, 2, 12>::new(
        PaddingFreeSponge::new(perm.clone()), TruncatedPermutation::new(perm.clone()), 0);
    let dft = Radix2DitParallel::<F>::default();
    let mut rng = StdRng::seed_from_u64(7);
    let mats: Vec<RowMajorMatrix<F>> = (0..12).map(|i| rand_mat(&mut rng, 1 << (5 + i % 4), 9 + i)).collect();
    let run = |m: &RowMajorMatrix<F>| {
        let lde = dft.coset_lde_batch(m.clone(), 2, F::GENERATOR).bit_reverse_rows().to_row_major_matrix();
        let (c, _) = mmcs.commit(vec![lde.clone()]);
        (lde.values, c)
    };
    pq_p3_gpu::disable();
    let want: Vec<_> = mats.iter().map(run).collect();
    let before = pq_p3_gpu::calls();
    pq_p3_gpu::enable();
    let got: Vec<_> = std::thread::scope(|sc| {
        let hs: Vec<_> = mats.iter().map(|m| sc.spawn(|| run(m))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    pq_p3_gpu::disable();
    let after = pq_p3_gpu::calls();
    assert!(after.0 >= before.0 + 12 && after.1 >= before.1 + 12, "the hooks were not used");
    assert_eq!(pq_p3_gpu::fallbacks(), 0, "a call fell back to the CPU");
    for (i, (w, g)) in want.iter().zip(&got).enumerate() {
        assert!(w.0 == g.0, "LDE {i} differs");
        assert_eq!(w.1, g.1, "commitment {i} differs");
    }
}
