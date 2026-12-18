//! Proving spends most of its time in two steps (bench/results/p3-block2-profile.txt): extending each table's
//! columns to the larger domain (coset LDE) and hashing the result into a Merkle tree with Poseidon2. This times both
//! at one size: on the CPU with Plonky3, as the prover does it, and on a GPU with ICICLE.
//!
//! pq-gpu-bench cpu  LOG_ROWS COLS LOG_BLOWUP
//! pq-gpu-bench gpu  LOG_ROWS COLS LOG_BLOWUP   (built with --features icicle; ICICLE_BACKEND_INSTALL_DIR set; ICICLE's CUDA
//!   backend needs a licence from Ingonyama's server, which refused connections on 2026-12-18, so only the cpu mode was
//!   measured: see bench/results/gpu-box-4090.txt)
//! pq-gpu-bench icpu LOG_ROWS COLS LOG_BLOWUP   (ICICLE on its CPU backend: checks the code without a GPU)
use p3_commit::Mmcs;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_24, KoalaBear, Poseidon2KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, Permutation, TruncatedPermutation};
use rand::{RngExt, SeedableRng};
use std::time::Instant;

type F = KoalaBear;
type Perm = Poseidon2KoalaBear<24>;
type Hash = PaddingFreeSponge<Perm, 24, 12, 12>;
type Compress = TruncatedPermutation<Perm, 2, 12, 24>;
type Packing = <F as Field>::Packing;
type Mmcs24 = MerkleTreeMmcs<Packing, Packing, Hash, Compress, 2, 12>;

const REPS: usize = 3;

/// Poseidon2 permutations to build the tree the prover builds: rows x ceil(cols / 12) to hash the leaves (rate 12),
/// then rows - 1 to compress pairs up to the root.
fn permutations(lde_rows: usize, cols: usize) -> usize {
    lde_rows * cols.div_ceil(12) + lde_rows - 1
}

fn random_matrix(rows: usize, cols: usize) -> RowMajorMatrix<F> {
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    RowMajorMatrix::new((0..rows * cols).map(|_| F::new(rng.random::<u32>() % 0x7f000001)).collect(), cols)
}

fn best(mut f: impl FnMut() -> f64) -> f64 {
    (0..REPS).map(|_| f()).fold(f64::MAX, f64::min)
}

fn cpu(log_rows: usize, cols: usize, log_blowup: usize) {
    let m = random_matrix(1 << log_rows, cols);
    let dft = Radix2DitParallel::<F>::default();
    let lde_t = best(|| {
        let m = m.clone();
        let t = Instant::now();
        let lde = dft.coset_lde_batch(m, log_blowup, F::GENERATOR);
        std::hint::black_box(lde.height());
        t.elapsed().as_secs_f64()
    });
    let lde = dft.coset_lde_batch(m, log_blowup, F::GENERATOR).to_row_major_matrix();
    let perm = default_koalabear_poseidon2_24();
    let mmcs = Mmcs24::new(Hash::new(perm.clone()), Compress::new(perm.clone()), 0);
    let tree_t = best(|| {
        let l = lde.clone();
        let t = Instant::now();
        let (root, _) = mmcs.commit(vec![l]);
        std::hint::black_box(root);
        t.elapsed().as_secs_f64()
    });
    // raw permutation rate, as the tree uses it: packed states, every thread
    let n = 1usize << 20;
    let perm_t = best(|| {
        let t = Instant::now();
        let chunks: Vec<_> = (0..rayon_threads()).collect();
        let per = n / chunks.len();
        std::thread::scope(|s| {
            for _ in &chunks {
                let p = perm.clone();
                s.spawn(move || {
                    let mut st = [Packing::ONE; 24];
                    for _ in 0..per / Packing::WIDTH {
                        p.permute_mut(&mut st);
                    }
                    std::hint::black_box(st);
                });
            }
        });
        t.elapsed().as_secs_f64()
    });
    report("cpu (Plonky3)", log_rows, cols, log_blowup, lde_t, None, tree_t, n as f64 / perm_t);
}

fn rayon_threads() -> usize {
    std::env::var("RAYON_NUM_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    })
}

#[allow(clippy::too_many_arguments)]
fn report(what: &str, log_rows: usize, cols: usize, log_blowup: usize, lde: f64, lde_xfer: Option<f64>, tree: f64, perms_s: f64) {
    let lde_rows = 1usize << (log_rows + log_blowup);
    let p = permutations(lde_rows, cols);
    println!("{what}: table 2^{log_rows} x {cols}, blowup 2^{log_blowup} -> 2^{} rows ({:.0} MB)", log_rows + log_blowup, (lde_rows * cols * 4) as f64 / 1e6);
    match lde_xfer {
        Some(x) => println!("  LDE: {:.3} s on the device, {:.3} s with copies to and from it", lde, x),
        None => println!("  LDE: {:.3} s", lde),
    }
    println!("  Merkle tree: {:.3} s ({} permutations, {:.2} M/s)", tree, p, p as f64 / tree / 1e6);
    println!("  Poseidon2 width 24, raw: {:.2} M permutations/s", perms_s / 1e6);
}

#[cfg(feature = "icicle")]
mod gpu {
    use super::*;
    use icicle_core::bignum::BigNum;
    use icicle_core::hash::HashConfig;
    use icicle_core::ntt::{self, NTTConfig, NTTDir, NTTInitDomainConfig, Ordering};
    use icicle_core::poseidon2::Poseidon2;
    use icicle_koalabear::field::ScalarField as G;
    use icicle_runtime::memory::{DeviceVec, HostSlice};

    fn sync() {
        icicle_runtime::stream::IcicleStream::default().synchronize().ok();
    }

    pub fn run(device: &str, log_rows: usize, cols: usize, log_blowup: usize) {
        if device != "CPU" {
            icicle_runtime::runtime::load_backend_from_env_or_default().unwrap();
        }
        icicle_runtime::set_device(&icicle_runtime::Device::new(device, 0)).unwrap();
        let n = 1usize << log_rows;
        let big = 1usize << (log_rows + log_blowup);
        ntt::initialize_domain(ntt::get_root_of_unity::<G>(big as u64).unwrap(), &NTTInitDomainConfig::default()).unwrap();
        let host: Vec<G> = random_matrix(n, cols).values.iter().map(|x| G::from_u32(x.as_canonical_u32())).collect();
        // row-major, as Plonky3 keeps it: each NTT runs down a column (columns_batch)
        let mut cfg = NTTConfig::<G>::default();
        cfg.batch_size = cols as i32;
        cfg.columns_batch = true;
        cfg.ordering = Ordering::kNN;
        let mut cfg2 = cfg.clone();
        cfg2.coset_gen = G::from_u32(F::GENERATOR.as_canonical_u32());
        let mut dev = f64::MAX;
        let with_copies = best(|| {
            // copy in, inverse NTT on the table, then (after zero-padding the coefficients) a coset NTT on the big one
            let t0 = Instant::now();
            let mut small = DeviceVec::<G>::device_malloc(n * cols).unwrap();
            small.copy_from_host(HostSlice::from_slice(&host)).unwrap();
            let mut coeffs = DeviceVec::<G>::device_malloc(n * cols).unwrap();
            sync();
            let t1 = Instant::now();
            ntt::ntt(&small[..], NTTDir::kInverse, &cfg, &mut coeffs[..]).unwrap();
            sync();
            let inv = t1.elapsed().as_secs_f64();
            // zero-padding goes through the host here; a real port would pad on the device, so it is not counted
            let mut padded = vec![G::zero(); big * cols];
            coeffs.copy_to_host(HostSlice::from_mut_slice(&mut padded[..n * cols])).unwrap();
            let mut dpad = DeviceVec::<G>::device_malloc(big * cols).unwrap();
            dpad.copy_from_host(HostSlice::from_slice(&padded)).unwrap();
            let mut out = DeviceVec::<G>::device_malloc(big * cols).unwrap();
            sync();
            let t2 = Instant::now();
            ntt::ntt(&dpad[..], NTTDir::kForward, &cfg2, &mut out[..]).unwrap();
            sync();
            let fwd = t2.elapsed().as_secs_f64();
            let t3 = Instant::now();
            let mut back = vec![G::zero(); big * cols];
            out.copy_to_host(HostSlice::from_mut_slice(&mut back)).unwrap();
            std::hint::black_box(&back);
            let copy_out = t3.elapsed().as_secs_f64();
            dev = dev.min(inv + fwd);
            // copies in and out plus both NTTs; the padding detour left out
            (t1 - t0).as_secs_f64() + inv + fwd + copy_out
        });
        let on_device = dev;
        // Poseidon2 width 24 on the device: one permutation per hash, as many as the tree needs
        let hasher = Poseidon2::new::<G>(24, None).unwrap();
        let per_in = 24usize;
        let batch = 1usize << 20;
        let input: Vec<G> = (0..batch * per_in).map(|i| G::from_u32(i as u32)).collect();
        let mut din = DeviceVec::<G>::device_malloc(batch * per_in).unwrap();
        din.copy_from_host(HostSlice::from_slice(&input)).unwrap();
        let out_elems = (hasher.output_size() as usize / std::mem::size_of::<G>()).max(1);
        let mut dout = DeviceVec::<G>::device_malloc(batch * out_elems).unwrap();
        let cfg_h = HashConfig::default();
        hasher.hash(&din[..], &cfg_h, &mut dout[..]).unwrap();
        sync();
        let perm_t = best(|| {
            let t = Instant::now();
            hasher.hash(&din[..], &cfg_h, &mut dout[..]).unwrap();
            sync();
            t.elapsed().as_secs_f64()
        });
        let rate = batch as f64 / perm_t;
        let lde_rows = big;
        let tree = permutations(lde_rows, cols) as f64 / rate;
        report(&format!("{device} (ICICLE)"), log_rows, cols, log_blowup, on_device, Some(with_copies), tree, rate);
        println!("  (Merkle tree on the device estimated from the permutation rate; ICICLE's Poseidon2 constants differ from Plonky3's, which changes the hashes, not the time)");
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: usize| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (log_rows, cols, log_blowup) = (arg(2, 14), arg(3, 32), arg(4, 4));
    match a.get(1).map(String::as_str).unwrap_or("cpu") {
        "cpu" => cpu(log_rows, cols, log_blowup),
        #[cfg(feature = "icicle")]
        "gpu" => gpu::run("CUDA", log_rows, cols, log_blowup),
        #[cfg(feature = "icicle")]
        "icpu" => gpu::run("CPU", log_rows, cols, log_blowup),
        m => panic!("unknown mode {m} (gpu and icpu need --features icicle)"),
    }
}
