//! KoalaBear coset LDEs on a GPU: [`enable`] sets the hook in this repository's copy of p3-dft (pq-zk/vendor), so
//! `Radix2DitParallel::coset_lde_batch` runs in csrc/p3gpu.cu. The result must equal the CPU code's word for word,
//! so proofs do not change; tests/match_cpu.rs checks that. Other fields and small inputs stay on the CPU.
//!
//! csrc/p3gpu.cu is the file the Poseidon2 block prover used (its Merkle and quotient kernels are not used here).

use std::any::type_name;
use std::mem::transmute_copy;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, Once};

use p3_dft::gpu_hook::{set_lde_hook, LdeRequest};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{
    KoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
    KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};

type F = KoalaBear;

extern "C" {
    fn p3g_init(ext_init: *const u32, ext_final: *const u32, internal: *const u32, diag: *const u32) -> i32;
    fn p3g_is_gpu() -> i32;
    fn p3g_max_slots() -> u32;
    fn p3g_lde(
        slot: u32,
        input: *const u32, h: u64, w: u64, added_bits: u32, shift: u32, g_small: u32, g_big: u32, one: u32,
        out: *mut *const u32, keep: i32, dev_out: *mut *mut u32,
    ) -> i32;
}

/// Each call holds a slot: its own CUDA stream and page-locked buffer (P3GPU_SLOTS, default 4).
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
static MIN_WORDS: AtomicUsize = AtomicUsize::new(1 << 16);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static FALLBACKS: AtomicUsize = AtomicUsize::new(0);
static MICROS: AtomicUsize = AtomicUsize::new(0);

fn word(x: F) -> u32 {
    // KoalaBear is one u32 in Montgomery form.
    unsafe { transmute_copy::<F, u32>(&x) }
}

/// The width-24 internal layer's diagonal, as p3-koala-bear's poseidon2.rs lists it (the C code's init wants it).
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
        assert_eq!(rc, 0, "pq-gpu-lde: the device did not start");
        let n = std::env::var("P3GPU_SLOTS").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(4);
        let n = n.clamp(1, unsafe { p3g_max_slots() });
        *SLOTS.free.lock().unwrap() = (0..n).rev().collect();
    });
}

/// Copy out of the slot's page-locked buffer on several plain threads (not rayon: a rayon worker waiting here
/// while holding a slot could pick up another task that waits for a slot).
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
    let mut buf: *const u32 = std::ptr::null();
    let mut dev: *mut u32 = std::ptr::null_mut();
    let rc = unsafe {
        p3g_lde(
            g.0,
            req.values.as_ptr(), h as u64, req.width as u64, req.added_bits as u32, req.shift, req.g_small,
            req.g_big, word(F::ONE), &mut buf, 0, &mut dev,
        )
    };
    if rc != 0 || buf.is_null() {
        FALLBACKS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut out = Vec::<u32>::with_capacity(n);
    // Every word is written by copy_out.
    unsafe { out.set_len(n) };
    copy_out(buf, &mut out);
    MICROS.fetch_add(t0.elapsed().as_micros() as usize, Ordering::Relaxed);
    CALLS.fetch_add(1, Ordering::SeqCst);
    Some(out)
}

/// Run KoalaBear coset LDEs through the kernels from now on.
pub fn enable() {
    init();
    set_lde_hook(Some(lde_hook));
}

/// Back to Plonky3's CPU code.
pub fn disable() {
    set_lde_hook(None);
}

/// True when built for a GPU, false when the kernels run on the CPU.
pub fn is_gpu() -> bool {
    unsafe { p3g_is_gpu() != 0 }
}

/// Inputs smaller than `words` field elements stay on the CPU (default 2^16).
pub fn set_min_words(words: usize) {
    MIN_WORDS.store(words, Ordering::SeqCst);
}

/// LDEs done by the kernels, LDEs they handed back to the CPU, and seconds in the hook (summed over threads).
pub fn stats() -> (usize, usize, f64) {
    (CALLS.load(Ordering::SeqCst), FALLBACKS.load(Ordering::Relaxed), MICROS.load(Ordering::Relaxed) as f64 / 1e6)
}
