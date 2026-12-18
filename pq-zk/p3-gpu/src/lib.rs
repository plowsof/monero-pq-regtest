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
use std::sync::{Condvar, Mutex, Once};

use p3_batch_stark::gpu_hook::{set_quotient_hook, QuotientRequest};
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

/// A piece of a layer's matrices on the device: `width` words a row (csrc/p3gpu.cu, PartRef).
#[repr(C)]
#[derive(Clone, Copy)]
struct PartRef {
    ptr: *const u32,
    width: u64,
}

extern "C" {
    fn p3g_init(ext_init: *const u32, ext_final: *const u32, internal: *const u32, diag: *const u32) -> i32;
    fn p3g_is_gpu() -> i32;
    fn p3g_times(out: *mut f64);
    fn p3g_max_slots() -> u32;
    fn p3g_permute(slot: u32, states: *mut u32, n: u64) -> i32;
    fn p3g_upload(slot: u32, host: *const u32, words: u64) -> *mut u32;
    fn p3g_free(slot: u32, dev: *mut u32);
    fn p3g_lde(
        slot: u32,
        input: *const u32, h: u64, w: u64, added_bits: u32, shift: u32, g_small: u32, g_big: u32, one: u32,
        out: *mut *const u32, keep: i32, dev_out: *mut *mut u32,
    ) -> i32;
    fn p3g_quotient_limits(base_regs: *mut u32, ext_regs: *mut u32) -> u32;
    fn p3g_quotient(
        slot: u32, code: *const u32, n_ins: u64, bconst: *const u32, n_bconst: u64, econst: *const u32,
        n_econst: u64, rows: u64, next: u64, main: *const u32, mw: u64, prep: *const u32, pw: u64,
        perm: *const u32, permw: u64, permh: u64, sel: *const *const u32, w: u32, out: *mut u32,
    ) -> i32;
    fn p3g_tree(
        slot: u32,
        parts: *const PartRef, first: *const u32, count: *const u32, computed: *const u64, padded: *const u64,
        inj_height: *const u64, n_layers: u32, out: *mut *const u32,
    ) -> i32;
}

/// LDE outputs left on the device for the Merkle tree that commits them next. A host buffer is recognised by
/// its address, its length and eight of its words, so a reused address with other contents is not mistaken
/// for it. A tree frees what it uses; the oldest go first past the budget.
struct Cached {
    host: usize,
    words: usize,
    sample: [u32; 8],
    dev: usize,
}

fn sample(words: &[u32]) -> [u32; 8] {
    core::array::from_fn(|i| words[i * (words.len() - 1) / 7])
}

static CACHE: Mutex<Vec<Cached>> = Mutex::new(Vec::new());
/// Device memory the cache may hold, in words (default 3 GiB of 32-bit words: 12 GiB).
static CACHE_WORDS: AtomicUsize = AtomicUsize::new(3 << 30);
static CACHE_HITS: AtomicUsize = AtomicUsize::new(0);

fn cache_put(slot: u32, host: &[u32], dev: *mut u32) {
    let mut c = CACHE.lock().unwrap();
    c.push(Cached { host: host.as_ptr() as usize, words: host.len(), sample: sample(host), dev: dev as usize });
    let budget = CACHE_WORDS.load(Ordering::Relaxed);
    while c.iter().map(|e| e.words).sum::<usize>() > budget {
        let old = c.remove(0);
        unsafe { p3g_free(slot, old.dev as *mut u32) };
    }
}

/// Take the device copy of `host` out of the cache, if it is there and unchanged.
fn cache_take(slot: u32, host: &[u32]) -> Option<*mut u32> {
    let mut c = CACHE.lock().unwrap();
    let i = c.iter().position(|e| e.host == host.as_ptr() as usize && e.words == host.len())?;
    let e = c.remove(i);
    if e.sample != sample(host) {
        unsafe { p3g_free(slot, e.dev as *mut u32) };
        return None;
    }
    Some(e.dev as *mut u32)
}

/// How many matrices a Merkle tree found already on the device.
pub fn cache_hits() -> usize {
    CACHE_HITS.load(Ordering::Relaxed)
}

/// Calls into the C code each hold a slot: its own CUDA stream and page-locked buffer, so calls in different
/// slots run on the card at once. The number of slots bounds how many LDEs and trees are on the card together
/// (device memory); P3GPU_SLOTS sets it (default 4).
struct Slots {
    free: Mutex<Vec<u32>>,
    ready: Condvar,
}
static SLOTS: Slots = Slots { free: Mutex::new(Vec::new()), ready: Condvar::new() };

struct SlotGuard(u32);

impl SlotGuard {
    fn take() -> Self {
        let mut f = SLOTS.free.lock().unwrap();
        loop {
            if let Some(i) = f.pop() {
                return SlotGuard(i);
            }
            f = SLOTS.ready.wait(f).unwrap();
        }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        SLOTS.free.lock().unwrap().push(self.0);
        SLOTS.ready.notify_one();
    }
}

static INIT: Once = Once::new();
static FALLBACKS: AtomicUsize = AtomicUsize::new(0);

/// How many calls the card could not do (out of device memory, say) and the CPU did instead.
pub fn fallbacks() -> usize {
    FALLBACKS.load(Ordering::Relaxed)
}
/// Inputs smaller than this many field elements stay on the CPU.
static MIN_WORDS: AtomicUsize = AtomicUsize::new(1 << 16);
static LDE_CALLS: AtomicUsize = AtomicUsize::new(0);
static Q_CALLS: AtomicUsize = AtomicUsize::new(0);
static T_Q: AtomicUsize = AtomicUsize::new(0);
static TREE_CALLS: AtomicUsize = AtomicUsize::new(0);
// Microseconds spent: LDE in total, tree rows gathered on the CPU, tree in the C code.
static T_LDE: AtomicUsize = AtomicUsize::new(0);
static T_STAGE: AtomicUsize = AtomicUsize::new(0);
static T_TREE: AtomicUsize = AtomicUsize::new(0);
static T_WAIT: AtomicUsize = AtomicUsize::new(0);

fn add(t: &AtomicUsize, since: std::time::Instant) {
    t.fetch_add(since.elapsed().as_micros() as usize, Ordering::Relaxed);
}

/// Seconds spent in the LDE hook, gathering tree rows, building trees in the C code, and waiting for a slot
/// (summed over threads).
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
        p3_batch_stark::gpu_hook::set_clock(Some(clock_us));
        let n = std::env::var("P3GPU_SLOTS").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(4);
        let n = n.clamp(1, unsafe { p3g_max_slots() });
        *SLOTS.free.lock().unwrap() = (0..n).rev().collect();
    });
}

/// Run LDEs and Merkle trees through the kernels from now on.
fn clock_us() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_micros() as u64
}

/// Seconds p3-batch-stark spent gathering the traces for the quotient hook (summed over threads).
pub fn quotient_gather_seconds() -> f64 {
    p3_batch_stark::gpu_hook::gather_seconds()
}

pub fn enable() {
    init();
    set_lde_hook(Some(lde_hook));
    set_tree_hook(Some(tree_hook));
    set_quotient_hook(Some(quotient_hook));
}

/// Back to Plonky3's CPU code.
pub fn disable() {
    set_lde_hook(None);
    set_tree_hook(None);
    set_quotient_hook(None);
}

/// Only the quotient through the kernels, LDEs and trees on the CPU: for tests.
pub fn enable_quotient_only() {
    init();
    set_lde_hook(None);
    set_tree_hook(None);
    set_quotient_hook(Some(quotient_hook));
}

/// With `on`, the CPU computes every quotient as well and a difference panics (p3-batch-stark's check).
pub fn check_quotients(on: bool) {
    p3_batch_stark::gpu_hook::set_check(on);
}

/// How many quotients were checked against the CPU's and found equal.
pub fn quotients_checked() -> usize {
    p3_batch_stark::gpu_hook::checked()
}

/// Seconds in the C code, summed over slots: LDE copy in, kernels, copy out; tree the same; quotient the same.
pub fn c_times() -> [f64; 9] {
    let mut t = [0f64; 9];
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

/// How many quotients the kernels have done, and the seconds spent on them (summed over threads).
pub fn quotients() -> (usize, f64) {
    (Q_CALLS.load(Ordering::SeqCst), T_Q.load(Ordering::Relaxed) as f64 / 1e6)
}

/// How many LDEs and Merkle trees the kernels have done.
pub fn calls() -> (usize, usize) {
    (LDE_CALLS.load(Ordering::SeqCst), TREE_CALLS.load(Ordering::SeqCst))
}

/// Poseidon2-24 on each state, through the kernel: for tests.
pub fn permute_batch(states: &mut [[F; 24]]) {
    init();
    let mut w: Vec<u32> = states.iter().flatten().map(|&x| word(x)).collect();
    let g = SlotGuard::take();
    assert_eq!(unsafe { p3g_permute(g.0, w.as_mut_ptr(), states.len() as u64) }, 0);
    for (s, c) in states.iter_mut().zip(w.chunks_exact(24)) {
        *s = core::array::from_fn(|i| unsafe { transmute_copy::<u32, F>(&c[i]) });
    }
}

/// Copy out of the slot's page-locked buffer on several threads (the destination's pages get touched in
/// parallel). Plain threads, not rayon: this runs holding a slot, and a rayon worker waiting here could pick up
/// another prover task that waits for a slot, and deadlock.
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
    let g = SlotGuard::take();
    add(&T_WAIT, t0);
    let t0 = std::time::Instant::now();
    let mut buf: *const u32 = std::ptr::null();
    let mut dev: *mut u32 = std::ptr::null_mut();
    let rc = unsafe {
        p3g_lde(
            g.0,
            req.values.as_ptr(), h as u64, req.width as u64, req.added_bits as u32, req.shift, req.g_small,
            req.g_big, word(F::ONE), &mut buf, 1, &mut dev,
        )
    };
    if rc != 0 || buf.is_null() || dev.is_null() {
        FALLBACKS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut out = Vec::<u32>::with_capacity(n);
    // Every word is written by copy_out below.
    unsafe { out.set_len(n) };
    copy_out(buf, &mut out);
    cache_put(g.0, &out, dev);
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

    // Matrices not stored as plain pieces are gathered row by row first, before taking a slot: rayon must not
    // run while a slot is held (a waiting worker could pick up another task that waits for one).
    enum Src<'b> {
        Raw(&'b [p3_matrix::RawPart]),
        Gathered(Vec<u32>, usize),
    }
    let t1 = std::time::Instant::now();
    let srcs: Vec<Vec<Src<'_>>> = layers
        .iter()
        .map(|l| {
            l.matrices
                .iter()
                .map(|m| {
                    let raw = m.parts.as_deref().filter(|ps| {
                        ps.iter().all(|p| p.row_bytes % 4 == 0 && p.height == m.height)
                            && ps.iter().map(|p| p.row_bytes / 4).sum::<usize>() == m.width
                    });
                    match raw {
                        Some(ps) => Src::Raw(ps),
                        None => {
                            let mut data = vec![0u32; m.height * m.width];
                            if m.width > 0 {
                                let band = (4096 / m.width).max(1) * m.width;
                                data.par_chunks_mut(band)
                                    .enumerate()
                                    .for_each(|(k, chunk)| (m.copy_rows)(k * (band / m.width), chunk));
                            }
                            Src::Gathered(data, m.width)
                        }
                    }
                })
                .collect()
        })
        .collect();
    add(&T_STAGE, t1);

    let t0 = std::time::Instant::now();
    let g = SlotGuard::take();
    add(&T_WAIT, t0);
    let t0 = std::time::Instant::now();

    // Every matrix as device parts, in layer order: from the cache, or uploaded as they lie.
    let mut parts = Vec::new();
    let mut to_free: Vec<*mut u32> = Vec::new();
    let (mut first, mut count, mut computed, mut padded, mut inj) = (vec![], vec![], vec![], vec![], vec![]);
    let mut failed = false;
    let mut put = |host: &[u32], width: usize, cached: bool, parts: &mut Vec<PartRef>| {
        let dev = match cached.then(|| cache_take(g.0, host)).flatten() {
            Some(d) => {
                CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                d
            }
            None => unsafe { p3g_upload(g.0, host.as_ptr(), host.len() as u64) },
        };
        if dev.is_null() {
            failed = true;
        } else {
            to_free.push(dev);
        }
        parts.push(PartRef { ptr: dev, width: width as u64 });
    };
    for (l, ls) in layers.iter().zip(&srcs) {
        first.push(parts.len() as u32);
        computed.push(l.computed as u64);
        padded.push(l.padded as u64);
        inj.push(l.matrices.first().map_or(0, |m| m.height as u64));
        for src in ls {
            match src {
                Src::Raw(ps) => {
                    for p in ps.iter() {
                        let width = p.row_bytes / 4;
                        if width == 0 || p.height == 0 {
                            continue;
                        }
                        // The matrix is borrowed for this call, so its rows are valid to read.
                        let host = unsafe { std::slice::from_raw_parts(p.ptr.cast::<u32>(), width * p.height) };
                        put(host, width, true, &mut parts);
                    }
                }
                Src::Gathered(data, width) => {
                    if !data.is_empty() {
                        put(data, *width, false, &mut parts);
                    }
                }
            }
        }
        count.push(parts.len() as u32 - *first.last().unwrap());
    }
    let give_up = |to_free: &[*mut u32]| {
        for &d in to_free {
            unsafe { p3g_free(g.0, d) };
        }
        FALLBACKS.fetch_add(1, Ordering::Relaxed);
        None
    };
    if failed {
        return give_up(&to_free);
    }

    let total: usize = padded.iter().sum::<u64>() as usize * 12;
    let mut buf: *const u32 = std::ptr::null();
    let rc = unsafe {
        p3g_tree(
            g.0,
            parts.as_ptr(), first.as_ptr(), count.as_ptr(), computed.as_ptr(), padded.as_ptr(), inj.as_ptr(),
            layers.len() as u32, &mut buf,
        )
    };
    if rc != 0 || buf.is_null() {
        return give_up(&to_free);
    }
    let mut out = Vec::<u32>::with_capacity(total);
    // Every word is written by copy_out below.
    unsafe { out.set_len(total) };
    copy_out(buf, &mut out);
    for d in to_free {
        unsafe { p3g_free(g.0, d) };
    }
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

fn quotient_hook(req: &QuotientRequest<'_>) -> Option<Vec<u32>> {
    type EF = p3_field::extension::BinomialExtensionField<F, 8>;
    let (mut nb, mut ne) = (0u32, 0u32);
    let d = unsafe { p3g_quotient_limits(&mut nb, &mut ne) } as usize;
    if req.field != type_name::<F>()
        || req.challenge != type_name::<EF>()
        || req.ext_degree != d
        || req.base_regs > nb
        || req.ext_regs > ne
        || req.rows * req.main_width.max(1) < MIN_WORDS.load(Ordering::SeqCst)
    {
        return None;
    }
    if std::env::var_os("P3GPU_STATS").is_some() {
        eprintln!(
            "quotient: {} rows, {} instructions, {} base and {} extension registers, main width {}, perm width {}",
            req.rows, req.code.len() / 4, req.base_regs, req.ext_regs, req.main_width, req.perm_width
        );
    }
    let t0 = std::time::Instant::now();
    let g = SlotGuard::take();
    add(&T_WAIT, t0);
    let t0 = std::time::Instant::now();
    let mut out = vec![0u32; req.rows * d];
    let sel: [*const u32; 4] = req.selectors.map(|s| s.as_ptr());
    let rc = unsafe {
        p3g_quotient(
            g.0, req.code.as_ptr(), (req.code.len() / 4) as u64, req.base_consts.as_ptr(),
            req.base_consts.len() as u64, req.ext_consts.as_ptr(), (req.ext_consts.len() / d) as u64,
            req.rows as u64, req.next_step as u64, req.main.as_ptr(), req.main_width as u64, req.prep.as_ptr(),
            req.prep_width as u64, req.perm.as_ptr(), req.perm_width as u64, req.perm_height.max(1) as u64,
            sel.as_ptr(), word(F::from_u32(3)), out.as_mut_ptr(),
        )
    };
    drop(g);
    if rc != 0 {
        FALLBACKS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    add(&T_Q, t0);
    Q_CALLS.fetch_add(1, Ordering::SeqCst);
    Some(out)
}
