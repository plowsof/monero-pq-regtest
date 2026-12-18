//! KoalaBear coset LDE and Poseidon2-24 Merkle trees on a GPU, for the block prover.
//!
//! [`enable`] sets the hooks in this repository's copies of p3-dft and p3-merkle-tree (pq-zk/vendor), so
//! `Radix2DitParallel::coset_lde_batch` and Merkle commits with Poseidon2-24 run in csrc/p3gpu.cu. Every
//! result must equal the CPU code's, word for word: the proofs do not change. Other fields, hashes and
//! small inputs stay on the CPU. Without the `cuda` feature the same kernels run on the CPU, slowly,
//! which is how the tests check them on a machine without a GPU.

use std::any::type_name;
use std::mem::transmute_copy;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, Once};

use p3_dft::gpu_hook::{set_lde_hook, LdeRequest};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{
    KoalaBear, Poseidon2KoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_merkle_tree::gpu_hook::{set_tree_hook, HookLayer, HookTypes};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use rayon::prelude::*;

type F = KoalaBear;
/// The hasher and compressor the hook accepts: the block prover's.
pub type Hash24 = PaddingFreeSponge<Poseidon2KoalaBear<24>, 24, 12, 12>;
pub type Compress24 = TruncatedPermutation<Poseidon2KoalaBear<24>, 2, 12, 24>;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MatRef {
    offset: u64,
    width: u32,
    height: u32,
}

extern "C" {
    fn p3g_init(ext_init: *const u32, ext_final: *const u32, internal: *const u32, diag: *const u32) -> i32;
    fn p3g_is_gpu() -> i32;
    fn p3g_times(out: *mut f64);
    fn p3g_permute(states: *mut u32, n: u64) -> i32;
    fn p3g_lde(
        input: *const u32, h: u64, w: u64, added_bits: u32, shift: u32, g_small: u32, g_big: u32, one: u32,
        out: *mut *const u32,
    ) -> i32;
    fn p3g_tree(
        data: *const u32, data_words: u64, mats: *const MatRef, first: *const u32, count: *const u32,
        computed: *const u64, padded: *const u64, n_layers: u32, out: *mut *const u32,
    ) -> i32;
}

/// The C side keeps one error flag, so calls go one at a time.
static LOCK: Mutex<()> = Mutex::new(());
static INIT: Once = Once::new();
/// Inputs smaller than this many field elements stay on the CPU.
static MIN_WORDS: AtomicUsize = AtomicUsize::new(1 << 16);
static LDE_CALLS: AtomicUsize = AtomicUsize::new(0);
static TREE_CALLS: AtomicUsize = AtomicUsize::new(0);
// Microseconds spent: LDE in total, tree rows gathered on the CPU, tree in the C code.
static T_LDE: AtomicUsize = AtomicUsize::new(0);
static T_STAGE: AtomicUsize = AtomicUsize::new(0);
static T_TREE: AtomicUsize = AtomicUsize::new(0);
static T_WAIT: AtomicUsize = AtomicUsize::new(0);

fn add(t: &AtomicUsize, since: std::time::Instant) {
    t.fetch_add(since.elapsed().as_micros() as usize, Ordering::Relaxed);
}

/// Seconds spent in the LDE hook, gathering tree rows, building trees in the C code, and waiting for the lock.
pub fn times() -> [f64; 4] {
    [&T_LDE, &T_STAGE, &T_TREE, &T_WAIT].map(|t| t.load(Ordering::Relaxed) as f64 / 1e6)
}

fn word(x: F) -> u32 {
    // KoalaBear is one u32 in Montgomery form.
    unsafe { transmute_copy::<F, u32>(&x) }
}

/// The width-24 internal layer's diagonal, as p3-koala-bear's poseidon2.rs lists it.
fn diag24() -> [F; 24] {
    let inv2 = |k: u64| F::TWO.exp_u64(k).inverse();
    let n = |k: u32| F::from_u32(k);
    [
        -n(2), n(1), n(2), inv2(1), n(3), n(4), -inv2(1), -n(3), -n(4), inv2(8), inv2(2), inv2(3),
        inv2(4), inv2(5), inv2(6), inv2(24), -inv2(8), -inv2(3), -inv2(4), -inv2(5), -inv2(6), -inv2(7),
        -inv2(9), -inv2(24),
    ]
}

fn init() {
    INIT.call_once(|| {
        let flat = |rows: &[[F; 24]]| rows.iter().flatten().map(|&x| word(x)).collect::<Vec<_>>();
        let ei = flat(&KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL);
        let ef = flat(&KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL);
        let int: Vec<u32> = KOALABEAR_POSEIDON2_RC_24_INTERNAL.iter().map(|&x| word(x)).collect();
        let diag: Vec<u32> = diag24().iter().map(|&x| word(x)).collect();
        let rc = unsafe { p3g_init(ei.as_ptr(), ef.as_ptr(), int.as_ptr(), diag.as_ptr()) };
        assert_eq!(rc, 0, "p3-gpu: could not set the Poseidon2 constants");
    });
}

/// Run LDEs and Merkle trees through the kernels from now on.
pub fn enable() {
    init();
    set_lde_hook(Some(lde_hook));
    set_tree_hook(Some(tree_hook));
}

/// Back to Plonky3's CPU code.
pub fn disable() {
    set_lde_hook(None);
    set_tree_hook(None);
}

/// Seconds in the C code: LDE copy in, kernels, copy out; tree copy in, kernels, copy out.
pub fn c_times() -> [f64; 6] {
    let mut t = [0f64; 6];
    unsafe { p3g_times(t.as_mut_ptr()) };
    t
}

/// True when built for a GPU, false when the kernels run on the CPU.
pub fn is_gpu() -> bool {
    unsafe { p3g_is_gpu() != 0 }
}

/// Inputs smaller than `words` field elements stay on the CPU (default 2^16).
pub fn set_min_words(words: usize) {
    MIN_WORDS.store(words, Ordering::SeqCst);
}

/// How many LDEs and Merkle trees the kernels have done.
pub fn calls() -> (usize, usize) {
    (LDE_CALLS.load(Ordering::SeqCst), TREE_CALLS.load(Ordering::SeqCst))
}

/// Poseidon2-24 on each state, through the kernel: for tests.
pub fn permute_batch(states: &mut [[F; 24]]) {
    init();
    let mut w: Vec<u32> = states.iter().flatten().map(|&x| word(x)).collect();
    let _g = LOCK.lock().unwrap();
    assert_eq!(unsafe { p3g_permute(w.as_mut_ptr(), states.len() as u64) }, 0);
    for (s, c) in states.iter_mut().zip(w.chunks_exact(24)) {
        *s = core::array::from_fn(|i| unsafe { transmute_copy::<u32, F>(&c[i]) });
    }
}

/// Copy out of the C code's page-locked buffer on several threads (the destination's pages get touched in
/// parallel). Plain threads, not rayon: this runs with LOCK held, and a rayon worker waiting here could pick up
/// another prover task that wants LOCK, and deadlock.
fn copy_out(src: *const u32, dst: &mut [u32]) {
    let src = unsafe { std::slice::from_raw_parts(src, dst.len()) };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let chunk = dst.len().div_ceil(threads).max(1 << 16);
    std::thread::scope(|sc| {
        for (d, s) in dst.chunks_mut(chunk).zip(src.chunks(chunk)) {
            sc.spawn(move || d.copy_from_slice(s));
        }
    });
}

fn lde_hook(req: &LdeRequest<'_>) -> Option<Vec<u32>> {
    if req.field != type_name::<F>() || req.values.len() < MIN_WORDS.load(Ordering::SeqCst) {
        return None;
    }
    let h = req.values.len() / req.width;
    let n = (h << req.added_bits) * req.width;
    let t0 = std::time::Instant::now();
    let mut out = Vec::<u32>::with_capacity(n);
    // Every word is written by copy_out below.
    unsafe { out.set_len(n) };
    let _g = LOCK.lock().unwrap();
    add(&T_WAIT, t0);
    let t0 = std::time::Instant::now();
    let mut buf: *const u32 = std::ptr::null();
    let rc = unsafe {
        p3g_lde(
            req.values.as_ptr(), h as u64, req.width as u64, req.added_bits as u32, req.shift, req.g_small,
            req.g_big, word(F::ONE), &mut buf,
        )
    };
    assert!(rc == 0 && !buf.is_null(), "p3-gpu: LDE failed");
    copy_out(buf, &mut out);
    add(&T_LDE, t0);
    LDE_CALLS.fetch_add(1, Ordering::SeqCst);
    Some(out)
}

fn tree_hook(t: &HookTypes, layers: &[HookLayer<'_>]) -> Option<Vec<Vec<u32>>> {
    if t.field != type_name::<F>()
        || t.digest_word != type_name::<F>()
        || t.hasher != type_name::<Hash24>()
        || t.compressor != type_name::<Compress24>()
        || t.arity != 2
        || t.digest_elems != 12
        || layers[1..].iter().any(|l| l.arity != 2)
    {
        return None;
    }
    let leaf_words: usize = layers[0].matrices.iter().map(|m| m.height * m.width).sum();
    if leaf_words < MIN_WORDS.load(Ordering::SeqCst) {
        return None;
    }

    let t0 = std::time::Instant::now();
    // Every matrix, one after another, in layer order.
    let mut mats = Vec::new();
    let (mut first, mut count, mut computed, mut padded) = (vec![], vec![], vec![], vec![]);
    let mut words = 0u64;
    for l in layers {
        first.push(mats.len() as u32);
        count.push(l.matrices.len() as u32);
        computed.push(l.computed as u64);
        padded.push(l.padded as u64);
        for m in &l.matrices {
            mats.push(MatRef { offset: words, width: m.width as u32, height: m.height as u32 });
            words += (m.height * m.width) as u64;
        }
    }
    let mut data = vec![0u32; words as usize];
    {
        // Copy bands of rows in parallel.
        let mut rest = data.as_mut_slice();
        let mut jobs = Vec::new();
        for m in layers.iter().flat_map(|l| &l.matrices) {
            let (mine, tail) = rest.split_at_mut(m.height * m.width);
            rest = tail;
            let band = (4096 / m.width.max(1)).max(1) * m.width.max(1);
            for (k, chunk) in mine.chunks_mut(band).enumerate() {
                jobs.push((m, k * (band / m.width.max(1)), chunk));
            }
        }
        jobs.into_par_iter().for_each(|(m, row, chunk)| {
            if m.width > 0 {
                (m.copy_rows)(row, chunk)
            }
        });
    }

    let total: u64 = padded.iter().sum::<u64>() * 12;
    let mut out = Vec::<u32>::with_capacity(total as usize);
    // Every word is written by copy_out below.
    unsafe { out.set_len(total as usize) };
    add(&T_STAGE, t0);
    let t0 = std::time::Instant::now();
    let _g = LOCK.lock().unwrap();
    add(&T_WAIT, t0);
    let t0 = std::time::Instant::now();
    let mut buf: *const u32 = std::ptr::null();
    let rc = unsafe {
        p3g_tree(
            data.as_ptr(), words, mats.as_ptr(), first.as_ptr(), count.as_ptr(), computed.as_ptr(),
            padded.as_ptr(), layers.len() as u32, &mut buf,
        )
    };
    assert!(rc == 0 && !buf.is_null(), "p3-gpu: Merkle tree failed");
    copy_out(buf, &mut out);
    add(&T_TREE, t0);
    TREE_CALLS.fetch_add(1, Ordering::SeqCst);
    let mut res = Vec::with_capacity(layers.len());
    let mut off = 0usize;
    for &p in &padded {
        let n = p as usize * 12;
        res.push(out[off..off + n].to_vec());
        off += n;
    }
    Some(res)
}
