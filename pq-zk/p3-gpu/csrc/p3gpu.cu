// KoalaBear LDE and Poseidon2-24 Merkle trees, for Plonky3's hooks (pq-zk/vendor).
//
// Built by nvcc for a GPU, or by a C++ compiler for the CPU (build.rs), where each "thread" runs in a
// loop: the CPU build checks the arithmetic against Plonky3 on a machine without a GPU.
//
// Field elements are KoalaBear (p = 2^31 - 2^24 + 1) in Plonky3's Montgomery form, as 32-bit words.
// Poseidon2's constants come from Rust at start-up (p3g_init), so nothing here is copied by hand.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>

// Seconds spent: LDE copy in, kernels, copy out; tree copy in, kernels, copy out.
static double g_t[6];
static double now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

typedef uint32_t u32;
typedef uint64_t u64;

#ifdef __CUDACC__
#include <cuda_runtime.h>
#define FN __host__ __device__ __forceinline__
#define DEV __device__ __forceinline__
#define CONSTMEM __constant__
#else
#define FN inline
#define DEV inline
#define CONSTMEM static
#endif

// ---- field ----

#define P 0x7f000001u
#define MU 0x81000001u  // P^-1 mod 2^32

FN u32 mred(u64 x) {
    u32 t = (u32)x * MU;
    u64 u = (u64)t * P;
    u32 hi = (u32)((x - u) >> 32);
    return x < u ? hi + P : hi;
}
FN u32 mmul(u32 a, u32 b) { return mred((u64)a * b); }
FN u32 madd(u32 a, u32 b) {
    u32 s = a + b;
    return s >= P ? s - P : s;
}
FN u32 msub(u32 a, u32 b) { return a >= b ? a - b : a + P - b; }
FN u32 mpow(u32 x, u64 e, u32 one) {
    u32 r = one;
    while (e) {
        if (e & 1) r = mmul(r, x);
        x = mmul(x, x);
        e >>= 1;
    }
    return r;
}
FN u64 bitrev(u64 x, unsigned bits) {
    u64 r = 0;
    for (unsigned i = 0; i < bits; i++) r |= ((x >> i) & 1) << (bits - 1 - i);
    return r;
}

// ---- Poseidon2, width 24 ----

#define WIDTH 24
#define RATE 12
#define DIGEST 12
#define HALF_FULL 4
#define PARTIAL 23

CONSTMEM u32 c_ext_init[HALF_FULL * WIDTH];
CONSTMEM u32 c_ext_final[HALF_FULL * WIDTH];
CONSTMEM u32 c_int[PARTIAL];
CONSTMEM u32 c_diag[WIDTH];

DEV u32 cube(u32 x) { return mmul(mmul(x, x), x); }

// Plonky3's apply_mat4: [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]].
DEV void mat4(u32* x) {
    u32 t01 = madd(x[0], x[1]), t23 = madd(x[2], x[3]);
    u32 t0123 = madd(t01, t23);
    u32 t01123 = madd(t0123, x[1]), t01233 = madd(t0123, x[3]);
    u32 x0 = x[0], x2 = x[2];
    x[3] = madd(t01233, madd(x0, x0));
    x[1] = madd(t01123, madd(x2, x2));
    x[0] = madd(t01123, t01);
    x[2] = madd(t01233, t23);
}

DEV void mds_light(u32* s) {
    for (int c = 0; c < WIDTH / 4; c++) mat4(s + 4 * c);
    u32 sums[4];
    for (int k = 0; k < 4; k++) {
        sums[k] = s[k];
        for (int c = 1; c < WIDTH / 4; c++) sums[k] = madd(sums[k], s[4 * c + k]);
    }
    for (int i = 0; i < WIDTH; i++) s[i] = madd(s[i], sums[i & 3]);
}

DEV void permute(u32* s) {
    mds_light(s);
    for (int r = 0; r < HALF_FULL; r++) {
        for (int i = 0; i < WIDTH; i++) s[i] = cube(madd(s[i], c_ext_init[r * WIDTH + i]));
        mds_light(s);
    }
    for (int r = 0; r < PARTIAL; r++) {
        s[0] = cube(madd(s[0], c_int[r]));
        u32 sum = s[0];
        for (int i = 1; i < WIDTH; i++) sum = madd(sum, s[i]);
        for (int i = 0; i < WIDTH; i++) s[i] = madd(mmul(s[i], c_diag[i]), sum);
    }
    for (int r = 0; r < HALF_FULL; r++) {
        for (int i = 0; i < WIDTH; i++) s[i] = cube(madd(s[i], c_ext_final[r * WIDTH + i]));
        mds_light(s);
    }
}

// ---- running kernels: a functor called once per index ----

#ifdef __CUDACC__
template <class K>
__global__ void run_kernel(K k, u64 n) {
    u64 i = (u64)blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) k(i);
}
static int g_err = 0;
template <class K>
static void launch(const K& k, u64 n) {
    if (n == 0) return;
    unsigned threads = 256;
    run_kernel<<<(unsigned)((n + threads - 1) / threads), threads>>>(k, n);
    if (cudaGetLastError() != cudaSuccess) g_err = 1;
}
static void* dalloc(size_t bytes) {
    void* p = 0;
    if (cudaMalloc(&p, bytes ? bytes : 4) != cudaSuccess) { g_err = 1; return 0; }
    return p;
}
static void dfree(void* p) { cudaFree(p); }
static void h2d(void* d, const void* h, size_t b) { if (cudaMemcpy(d, h, b, cudaMemcpyHostToDevice) != cudaSuccess) g_err = 1; }
static void d2h(void* h, const void* d, size_t b) { if (cudaMemcpy(h, d, b, cudaMemcpyDeviceToHost) != cudaSuccess) g_err = 1; }
static void dzero(void* d, size_t b) { if (cudaMemset(d, 0, b) != cudaSuccess) g_err = 1; }
static void dsync() { if (cudaDeviceSynchronize() != cudaSuccess) g_err = 1; }
static void* halloc_pinned(size_t b) { void* p = 0; if (cudaMallocHost(&p, b) != cudaSuccess) { g_err = 1; return 0; } return p; }
static void hfree_pinned(void* p) { cudaFreeHost(p); }
static int set_constants(const u32* ei, const u32* ef, const u32* in, const u32* dg) {
    int e = 0;
    e |= cudaMemcpyToSymbol(c_ext_init, ei, sizeof(c_ext_init)) != cudaSuccess;
    e |= cudaMemcpyToSymbol(c_ext_final, ef, sizeof(c_ext_final)) != cudaSuccess;
    e |= cudaMemcpyToSymbol(c_int, in, sizeof(c_int)) != cudaSuccess;
    e |= cudaMemcpyToSymbol(c_diag, dg, sizeof(c_diag)) != cudaSuccess;
    return e;
}
#else
static int g_err = 0;
template <class K>
static void launch(const K& k, u64 n) {
    for (u64 i = 0; i < n; i++) k(i);
}
static void* dalloc(size_t bytes) { return malloc(bytes ? bytes : 4); }
static void dfree(void* p) { free(p); }
static void h2d(void* d, const void* h, size_t b) { memcpy(d, h, b); }
static void d2h(void* h, const void* d, size_t b) { memcpy(h, d, b); }
static void dzero(void* d, size_t b) { memset(d, 0, b); }
static void dsync() {}
static void* halloc_pinned(size_t b) { return malloc(b); }
static void hfree_pinned(void* p) { free(p); }
static int set_constants(const u32* ei, const u32* ef, const u32* in, const u32* dg) {
    memcpy(c_ext_init, ei, sizeof(c_ext_init));
    memcpy(c_ext_final, ef, sizeof(c_ext_final));
    memcpy(c_int, in, sizeof(c_int));
    memcpy(c_diag, dg, sizeof(c_diag));
    return 0;
}
#endif

// Results come back into one reused page-locked buffer (fast to copy into); the caller copies them out of it,
// on many threads, before the next call.
static u32* g_pin = 0;
static size_t g_pin_words = 0;
static u32* pinned(size_t words) {
    if (words > g_pin_words) {
        // Locking pages is slow: take 1.5 GB at once rather than growing a step at a time.
        const size_t first = (size_t)384 << 20;
        if (!g_pin && words < first) words = first;
        if (g_pin) hfree_pinned(g_pin);
        g_pin = (u32*)halloc_pinned(words * 4);
        g_pin_words = g_pin ? words : 0;
    }
    return g_pin;
}

// ---- kernels ----

struct PermuteK {
    u32* states;
    DEV void operator()(u64 i) const {
        u32 s[WIDTH];
        for (int j = 0; j < WIDTH; j++) s[j] = states[i * WIDTH + j];
        permute(s);
        for (int j = 0; j < WIDTH; j++) states[i * WIDTH + j] = s[j];
    }
};

// One DIF butterfly stage of a column-batched NTT: natural order in, bit-reversed out after all stages.
// x is n rows of w columns; m is the half-size of this stage; tw[j] = omega_n^j for j < n/2.
struct DifStageK {
    u32* x;
    const u32* tw;
    u64 w, m, stride;  // stride = n / (2m)
    DEV void operator()(u64 t) const {
        u64 c = t % w, b = t / w;
        u64 k = b % m, i0 = (b / m) * 2 * m + k, i1 = i0 + m;
        u32 a = x[i0 * w + c], bb = x[i1 * w + c];
        x[i0 * w + c] = madd(a, bb);
        x[i1 * w + c] = mmul(msub(a, bb), tw[k * stride]);
    }
};

// After the inverse NTT (bit-reversed): coefficient i = bitrev(p) times shift^i / h, to natural order.
struct ScaleK {
    const u32* x;
    u32* out;
    const u32* scale;  // scale[i] = shift^i / h
    u64 w;
    unsigned log_h;
    DEV void operator()(u64 t) const {
        u64 c = t % w, p = t / w;
        u64 i = bitrev(p, log_h);
        out[i * w + c] = mmul(x[p * w + c], scale[i]);
    }
};

// Sponge over one row of a layer's matrices (PaddingFreeSponge, overwrite mode, rate 12). A matrix row is its
// parts' rows side by side, so a layer is just a list of parts, each `width` words a row, all of one height.
struct PartRef {
    const u32* ptr;  // device memory, row-major
    u64 width;
};

DEV void hash_row(const PartRef* parts, u32 n_parts, u64 r, u32* digest) {
    u32 s[WIDTH];
    for (int j = 0; j < WIDTH; j++) s[j] = 0;
    int pos = 0;
    for (u32 m = 0; m < n_parts; m++) {
        const u32* row = parts[m].ptr + r * parts[m].width;
        for (u64 j = 0; j < parts[m].width; j++) {
            s[pos++] = row[j];
            if (pos == RATE) {
                permute(s);
                pos = 0;
            }
        }
    }
    if (pos != 0) permute(s);
    for (int j = 0; j < DIGEST; j++) digest[j] = s[j];
}

DEV void compress2(const u32* a, const u32* b, u32* out) {
    u32 s[WIDTH];
    for (int j = 0; j < DIGEST; j++) {
        s[j] = a[j];
        s[DIGEST + j] = b[j];
    }
    permute(s);
    for (int j = 0; j < DIGEST; j++) out[j] = s[j];
}

struct LeafK {
    const PartRef* parts;
    u32 n_parts;
    u32* out;
    DEV void operator()(u64 r) const { hash_row(parts, n_parts, r, out + r * DIGEST); }
};

// A layer above the leaves, arity 2: compress two children, then any injected row.
struct NodeK {
    const u32* below;
    u32* out;
    const PartRef* parts;
    u32 n_parts;
    u64 inj_height;
    DEV void operator()(u64 i) const {
        u32 folded[DIGEST];
        compress2(below + (2 * i) * DIGEST, below + (2 * i + 1) * DIGEST, folded);
        // inj_height is 0 when no matrix joins this layer (a layer of empty-width matrices still joins).
        if (inj_height == 0) {
            for (int j = 0; j < DIGEST; j++) out[i * DIGEST + j] = folded[j];
            return;
        }
        u32 row[DIGEST];
        if (i < inj_height) {
            hash_row(parts, n_parts, i, row);
        } else {
            for (int j = 0; j < DIGEST; j++) row[j] = 0;
        }
        compress2(folded, row, out + i * DIGEST);
    }
};

// ---- entry points ----

extern "C" {

int p3g_init(const u32* ext_init, const u32* ext_final, const u32* internal, const u32* diag) {
    return set_constants(ext_init, ext_final, internal, diag);
}

int p3g_is_gpu(void) {
#ifdef __CUDACC__
    return 1;
#else
    return 0;
#endif
}

// Device buffers that live across calls (LDE outputs kept for the Merkle tree that follows).
u32* p3g_upload(const u32* host, u64 words) {
    double t0 = now_s();
    u32* d = (u32*)dalloc(words * 4);
    h2d(d, host, words * 4);
    g_t[3] += now_s() - t0;
    return g_err ? 0 : d;
}
void p3g_free(u32* d) { dfree(d); }

// n states of 24 words, permuted in place.
int p3g_permute(u32* states, u64 n) {
    g_err = 0;
    u32* d = (u32*)dalloc(n * WIDTH * 4);
    h2d(d, states, n * WIDTH * 4);
    PermuteK k = {d};
    launch(k, n);
    dsync();
    d2h(states, d, n * WIDTH * 4);
    dfree(d);
    return g_err;
}

// The last stages of a DIF NTT (half-sizes 2^(k-1) .. 1) touch only blocks of 2^k consecutive rows, so one
// launch does them all, a tile of 2^k rows by TILE_COLS columns at a time (in shared memory on a GPU).
#define TAIL_LOG 10
#define TILE_COLS 8
#ifdef __CUDACC__
__global__ void dif_tail_kernel(u32* x, const u32* tw, u64 n, u64 w, unsigned k) {
    __shared__ u32 t[(1 << TAIL_LOG) * TILE_COLS];
    u64 rows = 1ull << k;
    u64 col_groups = (w + TILE_COLS - 1) / TILE_COLS;
    u64 blk = blockIdx.x / col_groups, c0 = (blockIdx.x % col_groups) * TILE_COLS;
    u64 cols = w - c0 < TILE_COLS ? w - c0 : TILE_COLS;
    u64 base = blk * rows;
    for (u64 e = threadIdx.x; e < rows * TILE_COLS; e += blockDim.x) {
        u64 r = e / TILE_COLS, c = e % TILE_COLS;
        if (c < cols) t[e] = x[(base + r) * w + c0 + c];
    }
    __syncthreads();
    for (u64 m = rows / 2; m >= 1; m /= 2) {
        u64 stride = n / (2 * m);
        for (u64 e = threadIdx.x; e < (rows / 2) * TILE_COLS; e += blockDim.x) {
            u64 b = e / TILE_COLS, c = e % TILE_COLS;
            if (c < cols) {
                u64 kk = b % m, i0 = (b / m) * 2 * m + kk, i1 = i0 + m;
                u32 a = t[i0 * TILE_COLS + c], bb = t[i1 * TILE_COLS + c];
                t[i0 * TILE_COLS + c] = madd(a, bb);
                t[i1 * TILE_COLS + c] = mmul(msub(a, bb), tw[kk * stride]);
            }
        }
        __syncthreads();
    }
    for (u64 e = threadIdx.x; e < rows * TILE_COLS; e += blockDim.x) {
        u64 r = e / TILE_COLS, c = e % TILE_COLS;
        if (c < cols) x[(base + r) * w + c0 + c] = t[e];
    }
}
static void dif_tail(u32* x, const u32* tw, u64 n, u64 w, unsigned k) {
    u64 blocks = (n >> k) * ((w + TILE_COLS - 1) / TILE_COLS);
    if (blocks == 0) return;
    dif_tail_kernel<<<(unsigned)blocks, 256>>>(x, tw, n, w, k);
    if (cudaGetLastError() != cudaSuccess) g_err = 1;
}
#else
// The same stages and order, one block of rows at a time, in place.
static void dif_tail(u32* x, const u32* tw, u64 n, u64 w, unsigned k) {
    u64 rows = 1ull << k;
    for (u64 base = 0; base < n; base += rows)
        for (u64 m = rows / 2; m >= 1; m /= 2)
            for (u64 b = 0; b < rows / 2; b++)
                for (u64 c = 0; c < w; c++) {
                    u64 kk = b % m, i0 = base + (b / m) * 2 * m + kk, i1 = i0 + m;
                    u32 a = x[i0 * w + c], bb = x[i1 * w + c];
                    x[i0 * w + c] = madd(a, bb);
                    x[i1 * w + c] = mmul(msub(a, bb), tw[kk * (n / (2 * m))]);
                }
}
#endif

static void ntt_dif(u32* d, u64 n, u64 w, u32 omega, u32 one) {
    // tw[j] = omega^j for j < n/2
    u64 half = n / 2;
    u32* tw = (u32*)malloc((half ? half : 1) * 4);
    u32 x = one;
    for (u64 j = 0; j < half; j++) {
        tw[j] = x;
        x = mmul(x, omega);
    }
    u32* dtw = (u32*)dalloc(half * 4);
    h2d(dtw, tw, half * 4);
    free(tw);
    // Stages with half-size above 2^(TAIL_LOG-1) one launch each, then the rest in one launch.
    unsigned log_n = 0;
    while ((1ull << log_n) < n) log_n++;
    unsigned k = log_n < TAIL_LOG ? log_n : TAIL_LOG;
    for (u64 m = half; m >= 1 && m > (1ull << k) / 2; m /= 2) {
        DifStageK st = {d, dtw, w, m, n / (2 * m)};
        launch(st, half * w);
    }
    if (k > 0) dif_tail(d, dtw, n, w, k);
    dsync();
    dfree(dtw);
}

// Coset LDE of h rows by w columns (evaluations on the subgroup of size h) onto shift * K, |K| = h << added.
// Output: (h << added) rows in bit-reversed order, as Plonky3's Radix2DitParallel stores them.
// The result is left in a page-locked buffer; *out points to it until the next call.
// With keep set, the output also stays on the device: *dev_out, freed by the caller with p3g_free.
int p3g_lde(const u32* in, u64 h, u64 w, unsigned added_bits, u32 shift, u32 g_small, u32 g_big, u32 one,
            u32** out_buf, int keep, u32** dev_out) {
    g_err = 0;
    unsigned log_h = 0;
    while ((1ull << log_h) < h) log_h++;
    u64 big = h << added_bits;

    double t0 = now_s();
    u32* d = (u32*)dalloc(h * w * 4);
    h2d(d, in, h * w * 4);
    double t1 = now_s();
    g_t[0] += t1 - t0;
    // inverse NTT: twiddles of g_small^-1 = g_small^(h-1)
    ntt_dif(d, h, w, mpow(g_small, h - 1, one), one);

    // scale[i] = shift^i / h
    u32* scale = (u32*)malloc(h * 4);
    // h in Montgomery form, by doubling one (h is a power of two), then 1/h = h^(p-2).
    u32 hm = one;
    for (unsigned i = 0; i < log_h; i++) hm = madd(hm, hm);
    u32 x = mpow(hm, (u64)P - 2, one);
    for (u64 i = 0; i < h; i++) {
        scale[i] = x;
        x = mmul(x, shift);
    }
    u32* dscale = (u32*)dalloc(h * 4);
    h2d(dscale, scale, h * 4);
    free(scale);

    u32* dbig = (u32*)dalloc(big * w * 4);
    dzero(dbig, big * w * 4);
    ScaleK sk = {d, dbig, dscale, w, log_h};
    launch(sk, h * w);
    dsync();
    dfree(d);
    dfree(dscale);

    ntt_dif(dbig, big, w, g_big, one);
    double t2 = now_s();
    g_t[1] += t2 - t1;
    u32* out = pinned(big * w);
    *out_buf = out;
    d2h(out, dbig, big * w * 4);
    if (keep) {
        *dev_out = dbig;
    } else {
        dfree(dbig);
    }
    g_t[2] += now_s() - t2;
    return g_err;
}

// One Merkle tree, arity 2, layer by layer. parts[] are device pieces of the matrices, grouped by layer: layer l
// uses parts[first[l] .. first[l] + count[l]], with inj_height[l] rows (layer 0: computed[0]). Layer l has
// computed[l] nodes and is padded with zero digests to padded[l]. Every layer, padded[l] * 12 words each, one
// after another, is left in the page-locked buffer *out_buf.
int p3g_tree(const PartRef* parts, const u32* first, const u32* count, const u64* computed, const u64* padded,
             const u64* inj_height, u32 n_layers, u32** out_buf) {
    g_err = 0;
    double t1 = now_s();
    u32 n_parts = 0;
    for (u32 l = 0; l < n_layers; l++) n_parts = first[l] + count[l] > n_parts ? first[l] + count[l] : n_parts;
    PartRef* dparts = (PartRef*)dalloc(n_parts * sizeof(PartRef));
    h2d(dparts, parts, n_parts * sizeof(PartRef));

    u32** layers = (u32**)malloc(n_layers * sizeof(u32*));
    for (u32 l = 0; l < n_layers; l++) {
        layers[l] = (u32*)dalloc(padded[l] * DIGEST * 4);
        dzero(layers[l], padded[l] * DIGEST * 4);
        if (l == 0) {
            LeafK k = {dparts + first[0], count[0], layers[0]};
            launch(k, computed[0]);
        } else {
            NodeK k = {layers[l - 1], layers[l], dparts + first[l], count[l], inj_height[l]};
            launch(k, computed[l]);
        }
    }
    dsync();
    double t2 = now_s();
    g_t[4] += t2 - t1;
    u64 total = 0;
    for (u32 l = 0; l < n_layers; l++) total += padded[l] * DIGEST;
    u32* out = pinned(total);
    *out_buf = out;
    u64 off = 0;
    for (u32 l = 0; l < n_layers; l++) {
        d2h(out + off, layers[l], padded[l] * DIGEST * 4);
        off += padded[l] * DIGEST;
        dfree(layers[l]);
    }
    free(layers);
    dfree(dparts);
    g_t[5] += now_s() - t2;
    return g_err;
}

void p3g_times(double* out) {
    for (int i = 0; i < 6; i++) out[i] = g_t[i];
}

}  // extern "C"
