//! Paths 1 and 2 of the relation, as field work on the migration row.
//!
//! 5. shared scalar: R is the leaf's tx key or aux tx key, decompressed as dalek does; D = (8 v) R compressed,
//!    with v = sk_view mod l; k = Hs(D || varint(index)).
//! 7. hidden amount: amount = encrypted amount xor Keccak("amount" || k) and z = Hs("commitment_mask" || k), or
//!    for the long form z = enc_mask - Hs(k) and a = enc_amount - Hs(Hs(k)) mod l.
//! Path 2 only:
//! 6. x = k + s mod l.
//! 8. sk_spend and sk_view from the seed bytes: Hs(seed) and Hs(sk_spend) (ledger, wallet2 hashed), for mymonero
//!    Hs(seed16) and Hs(Keccak(seed16)), for polyseed reduce(PBKDF2-HMAC-SHA256(p, salt, 10000)) and Hs(sk_spend),
//!    for trezor reduce(first 32 bytes of SHA-512(seed192)) and Hs(sk_spend), for cake reduce(k) and Hs(sk_spend)
//!    with k = k_par + first 32 bytes of HMAC-SHA512(c_par, compressed(k_par G) || 0000) mod n on secp256k1.
//! 9, 10. s = sk_spend + m, with m = 0 for (0, 0), else Hs("SubAddr\0" || sk_view || major || minor).
//!
//! Every check is gated by a bit that is the row's active flag times the path's, so a path 0 row (and a
//! padding row) holds dummy values that satisfy the arithmetic and asks nothing of the other tables.

use num_bigint::BigUint;

use crate::bytes::XOR_BUS;
use crate::ed::{self, Fe, Ops, Point};
use crate::field25519::LIMBS;
use crate::field25519::{SECP_N, SECP_P};
use crate::{keccak, pbkdf2, secp, sha256, sha512, smul};

// leaf content offsets (after "pq_leaf")
pub const TX_KEY: usize = 73;
pub const TX_AUX: usize = 105;
pub const INDEX: usize = 137;
pub const ENC_AMOUNT: usize = 145;
pub const ENC_MASK_LONG: usize = 153;
pub const ENC_AMOUNT_LONG: usize = 185;

/// The compressed Ed25519 base point: R on rows that do not scan, so decompression always succeeds.
const G_ENC: [u8; 32] = {
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    b
};

/// A message to another table, sent when `gate` is 1.
pub struct Msg<T> {
    pub bus: &'static str,
    pub fields: Vec<T>,
    pub gate: T,
}

/// What the trace generator knows beyond the row's columns.
#[derive(Clone)]
pub struct Hints {
    pub p1: bool,
    pub p2: bool,
    pub use_tx: bool,
    pub use_aux: bool,
    pub view: [u8; 32],
    /// (8 v) R, as the scalar multiplication table's last row holds it
    pub smul_out: Point<i64>,
    pub s: [u8; 32],
    pub major_minor: [u8; 8],
    pub mymonero: bool,
    pub keccak_seed: bool,
    pub polyseed: bool,
    pub trezor: bool,
    /// seed_derived_bytes, zero after their length
    pub seed: [u8; SEED_BYTES],
    pub pbkdf2_out: [u8; 32],
    /// SHA-512 of the trezor seed: the chaining value after its first block, and the digest
    pub sha512_mid: [u64; 8],
    pub sha512_out: [u64; 8],
    pub cake: bool,
    pub cake_hints: CakeHints,
}

/// What the cake scheme's checks need: k_par G from the secp table, and the HMAC's compressions.
#[derive(Clone)]
pub struct CakeHints {
    pub point: secp::Proj<i64>,
    pub istate: [u64; 8],
    pub ostate: [u64; 8],
    pub inner: [u8; 64],
    pub mac: [u64; 8],
}

impl CakeHints {
    /// For k_par and c_par as the seed holds them (big-endian k_par); k_par must be in 1..n.
    pub fn new(k_par_be: &[u8], c_par: &[u8]) -> Self {
        let mut k_le: [u8; 32] = k_par_be.try_into().unwrap();
        k_le.reverse();
        let point = secp::trace::<p3_koala_bear::KoalaBear>(&[k_le], &mut crate::bytes::ByteCounts::default()).1.remove(0);
        let msg = cake_message(&point);
        let words = |b: &[u8]| sha512::words(b);
        let pad = |x: u8| {
            let mut k = [x; 128];
            for (i, &c) in c_par.iter().enumerate() {
                k[i] ^= c;
            }
            k
        };
        let istate = sha512::compress(sha512::IV, words(&pad(0x36)));
        let ostate = sha512::compress(sha512::IV, words(&pad(0x5c)));
        let mut blk = [0u8; 128];
        blk[..37].copy_from_slice(&msg);
        blk[37..].copy_from_slice(&padding(37));
        let inner: [u8; 64] = sha512::compress(istate, words(&blk)).iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>().try_into().unwrap();
        blk[..64].copy_from_slice(&inner);
        blk[64..].copy_from_slice(&padding(64));
        let mac = sha512::compress(ostate, words(&blk));
        CakeHints { point, istate, ostate, inner, mac }
    }
}

impl Default for CakeHints {
    fn default() -> Self {
        CakeHints { point: secp::identity(), istate: [0; 8], ostate: [0; 8], inner: [0; 64], mac: [0; 8] }
    }
}

/// compressed(P) || 00000000 for the point the secp table gives.
fn cake_message(pt: &secp::Proj<i64>) -> [u8; 37] {
    let (x, y) = secp::affine(pt);
    let mut m = [0u8; 37];
    m[0] = 2 + (y.bit(0) as u8);
    let xb = x.to_bytes_be();
    m[33 - xb.len()..33].copy_from_slice(&xb);
    m
}

/// SHA-512 padding bytes after `n` bytes of a second block that follows one full block.
fn padding(n: usize) -> Vec<u8> {
    let pad = sha512::jobs(&vec![0u8; 128 + n]).0[1].m;
    pad.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>()[n..].to_vec()
}

/// The longest seed_derived_bytes: trezor's 192.
pub const SEED_BYTES: usize = 192;

impl Default for Hints {
    fn default() -> Self {
        Hints {
            p1: false,
            p2: false,
            use_tx: false,
            use_aux: false,
            view: [0; 32],
            smul_out: ed::identity(),
            s: [0; 32],
            major_minor: [0; 8],
            mymonero: false,
            keccak_seed: false,
            polyseed: false,
            trezor: false,
            seed: [0; SEED_BYTES],
            pbkdf2_out: [0; 32],
            sha512_mid: [0; 8],
            sha512_out: [0; 8],
            cake: false,
            cake_hints: CakeHints::default(),
        }
    }
}

/// The row's columns this work reads.
pub struct RowIn<T> {
    pub active: T,
    pub path: T,
    pub content: Vec<T>,
    pub flags: Vec<T>,
    pub x: Fe<T>,
    pub mask: Fe<T>,
    pub amount: Vec<T>,
}

/// A bit column equal to `e` (a 0/1 expression), to keep later constraints' degree low.
fn gate<O: Ops>(o: &mut O, e: O::T) -> O::T {
    let v = o.t_int(&e).map(|v| v == 1);
    let b = o.alloc_bit(v);
    o.assert_t_eq(&b, &e);
    b
}

/// a = b where g is 1; `what` names the equation when the trace breaks it.
fn gated_eq<O: Ops>(o: &mut O, what: &str, g: &O::T, a: &[O::T], b: &[O::T]) {
    for (x, y) in a.iter().zip(b) {
        if let (Some(1), Some(u), Some(v)) = (o.t_int(g), o.t_int(x), o.t_int(y)) {
            assert_eq!(u, v, "{what} fails in the trace");
        }
        o.assert_t_eq(&(g.clone() * x.clone()), &(g.clone() * y.clone()));
    }
}

fn consts<O: Ops>(o: &O, b: &[u8]) -> Vec<O::T> {
    b.iter().map(|&v| o.tconst(v as i64)).collect()
}

/// Keccak of one padded block, through the hasher table: the digest's 32 byte columns.
fn hash_block<O: Ops>(o: &mut O, msgs: &mut Vec<Msg<O::T>>, g: &O::T, block: Vec<O::T>) -> Vec<O::T> {
    assert_eq!(block.len(), keccak::RATE);
    let vals: Option<Vec<u8>> = block.iter().map(|t| o.t_int(t).map(|v| v as u8)).collect();
    let digest = vals.map(|v| keccak::hash_block(&v.try_into().unwrap()).1.to_vec());
    let d = o.alloc_bytes(digest, 32);
    msgs.push(Msg { bus: keccak::BUS, fields: [block, d.clone()].concat(), gate: g.clone() });
    d
}

/// Keccak(prefix || data), data bytes.
fn hash<O: Ops>(o: &mut O, msgs: &mut Vec<Msg<O::T>>, g: &O::T, prefix: &[u8], data: &[O::T]) -> Vec<O::T> {
    let n = prefix.len() + data.len();
    let pad = keccak::pad(&vec![0u8; n]);
    let mut block = consts(o, prefix);
    block.extend(data.iter().cloned());
    block.extend(consts(o, &pad[n..]));
    hash_block(o, msgs, g, block)
}

/// Bytes `from..` of a padded block whose message and pad byte end before `from`: zeros, then the final 0x80.
fn last_bytes(from: usize) -> Vec<u8> {
    let mut t = vec![0u8; keccak::RATE - from];
    *t.last_mut().unwrap() = 0x80;
    t
}

/// 8 a for canonical a (below l, so 8 a fits 32 bytes): bytes and byte carries.
fn times8<O: Ops>(o: &mut O, a: &Fe<O::T>) -> Fe<O::T> {
    let vals: Option<Vec<i64>> = a.iter().map(|t| o.t_int(t)).collect();
    let (res, car) = match vals {
        Some(v) => {
            let (mut r, mut c, mut carry) = (vec![], vec![], 0i64);
            for &x in &v {
                let t = 8 * x + carry;
                r.push((t & 255) as u8);
                carry = t >> 8;
                c.push(carry as u8);
            }
            c.pop();
            (Some(r), Some(c))
        }
        None => (None, None),
    };
    let r = o.alloc_bytes(res, LIMBS);
    let c = o.alloc_bytes(car, LIMBS - 1);
    for i in 0..LIMBS {
        let mut lhs = r[i].clone();
        if i < LIMBS - 1 {
            lhs = lhs + c[i].clone() * o.tconst(256);
        }
        let mut rhs = a[i].clone() * o.tconst(8);
        if i > 0 {
            rhs = rhs + c[i - 1].clone();
        }
        o.assert_t_eq(&lhs, &rhs);
    }
    r
}

/// Big-endian words of bytes, as (lo, hi) halves.
fn be_halves<O: Ops>(o: &O, b: &[O::T]) -> Vec<O::T> {
    let k = o.tconst(256);
    b.chunks(4)
        .flat_map(|w| [w[2].clone() * k.clone() + w[3].clone(), w[0].clone() * k.clone() + w[1].clone()])
        .collect()
}

/// Big-endian 64-bit words of bytes, as quarters, low first.
fn be_quarters<O: Ops>(o: &O, b: &[O::T]) -> Vec<O::T> {
    let k = o.tconst(256);
    b.chunks(8).flat_map(|w| (0..4).rev().map(|j| w[2 * j].clone() * k.clone() + w[2 * j + 1].clone()).collect::<Vec<_>>()).collect()
}

fn word_quarters(v: &[u64]) -> Vec<i64> {
    v.iter().flat_map(|&w| (0..4).map(move |j| ((w >> (16 * j)) & 0xffff) as i64)).collect()
}

/// PBKDF2-HMAC-SHA256 over `rounds` rounds, with the table's compressions.
pub fn pbkdf2_rounds(job: &pbkdf2::Job, rounds: usize) -> [u8; 32] {
    let (is, os) = pbkdf2::states(&job.password);
    let salt = sha256::words(&[&job.salt[..], &[0u8; 32]].concat());
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(&salt[..8]);
    m[8] = 1;
    m[9] = 0x8000_0000;
    m[15] = 800;
    let mut acc = [0u8; 32];
    for _ in 0..rounds {
        let inner = sha256::compress(is, m);
        let mut om = [0u32; 16];
        om[..8].copy_from_slice(&inner);
        om[8] = 0x8000_0000;
        om[15] = 768;
        let u = sha256::compress(os, om);
        for (i, b) in u.iter().flat_map(|w| w.to_be_bytes()).enumerate() {
            acc[i] ^= b;
        }
        m = om;
        m[..8].copy_from_slice(&u);
    }
    acc
}

/// Bytes that are not all zero where g is 1: their sum s (at most 8160) has s - 1 = lo + 256 hi with lo and hi
/// bytes, which s = 0 (s - 1 = p - 1 in the field) cannot meet.
fn nonzero_bytes<O: Ops>(o: &mut O, g: &O::T, b: &[O::T]) {
    let sum = b.iter().fold(o.tconst(0), |acc, x| acc + x.clone());
    let v = match (o.t_int(g), o.t_int(&sum)) {
        (Some(1), Some(s)) => {
            assert!(s >= 1, "the bytes are all zero");
            Some(vec![((s - 1) & 255) as u8, ((s - 1) >> 8) as u8])
        }
        (Some(_), Some(_)) => Some(vec![0, 0]),
        _ => None,
    };
    let lh = o.alloc_bytes(v, 2);
    let rhs = lh[0].clone() + lh[1].clone() * o.tconst(256);
    o.assert_t_eq(&(g.clone() * (sum - o.tconst(1))), &(g.clone() * rhs));
}

fn bytes_fe<O: Ops>(o: &O, b: &[O::T]) -> Fe<O::T> {
    let mut v = b.to_vec();
    v.resize(LIMBS, o.tconst(0));
    v
}

pub fn scan_ops<O: Ops>(o: &mut O, r: &RowIn<O::T>, h: Option<&Hints>) -> Vec<Msg<O::T>> {
    let mut msgs = vec![];
    let zero = o.tconst(0);
    let one = o.tconst(1);

    // the path: bits p1, p2 with path = p1 + 2 p2
    let p1 = o.alloc_bit(h.map(|h| h.p1));
    let p2 = o.alloc_bit(h.map(|h| h.p2));
    o.assert_t_eq(&(p1.clone() * p2.clone()), &zero);
    o.assert_t_eq(&(p1.clone() + p2.clone() * o.tconst(2)), &r.path);
    let sa = gate(o, r.active.clone() * (p1.clone() + p2.clone()));
    let s2 = gate(o, r.active.clone() * p2);

    // 5. R: exactly one of the tx key and the aux tx key, and the leaf has it
    let ut = o.alloc_bit(h.map(|h| h.use_tx));
    let ua = o.alloc_bit(h.map(|h| h.use_aux));
    o.assert_t_eq(&(ut.clone() * ua.clone()), &zero);
    o.assert_t_eq(&(sa.clone() * (ut.clone() + ua.clone())), &sa);
    o.assert_t_eq(&(ut.clone() * (one.clone() - r.flags[2].clone())), &zero);
    o.assert_t_eq(&(ua.clone() * (one.clone() - r.flags[3].clone())), &zero);
    let g_enc = consts(o, &G_ENC);
    let r_aux = o.select(&ua, &r.content[TX_AUX..TX_AUX + 32].to_vec(), &g_enc);
    let r_enc = o.select(&ut, &r.content[TX_KEY..TX_KEY + 32].to_vec(), &r_aux);
    let rp = ed::decompress_ops(o, &r_enc);

    // D = (8 v) R
    let view = o.alloc_bytes(h.map(|h| h.view.to_vec()), 32);
    let v = ed::reduce_l(o, &view);
    let v8 = times8(o, &v);
    let out = o.alloc_raw(
        h.map(|h| [h.smul_out.x.clone(), h.smul_out.y.clone(), h.smul_out.z.clone(), h.smul_out.t.clone()].concat()),
        4 * LIMBS,
    );
    let outp = Point { x: out[..LIMBS].to_vec(), y: out[LIMBS..2 * LIMBS].to_vec(), z: out[2 * LIMBS..3 * LIMBS].to_vec(), t: out[3 * LIMBS..].to_vec() };
    msgs.push(Msg { bus: smul::BUS, fields: [v8, rp.x, rp.y, rp.kt, out.clone()].concat(), gate: sa.clone() });
    let d = ed::compress(o, &outp);

    // k = Hs(D || varint(index)): the index's 64 bits, suffix ORs say which varint bytes are present
    let idx = r.content[INDEX..INDEX + 8].to_vec();
    let bits: Vec<O::T> = (0..64)
        .map(|j| {
            let v = o.t_int(&idx[j / 8]).map(|b| (b >> (j % 8)) & 1 == 1);
            o.alloc_bit(v)
        })
        .collect();
    for i in 0..8 {
        let s = (0..8).fold(o.tconst(0), |acc, k| acc + bits[8 * i + k].clone() * o.tconst(1 << k));
        o.assert_t_eq(&s, &idx[i]);
    }
    let mut or = vec![zero.clone(); 65];
    for j in (0..64).rev() {
        let e = bits[j].clone() + or[j + 1].clone() - bits[j].clone() * or[j + 1].clone();
        or[j] = gate(o, e);
    }
    let present = |i: usize| if i == 0 { one.clone() } else { or[7 * i].clone() };
    let mut block = d.clone();
    for i in 0..10 {
        let low = (0..7).filter(|k| 7 * i + k < 64).fold(o.tconst(0), |acc, k| acc + bits[7 * i + k].clone() * o.tconst(1 << k));
        let cont = if i < 9 { present(i + 1) } else { zero.clone() };
        let prev = if i == 0 { one.clone() } else { present(i - 1) };
        block.push(low + cont * o.tconst(128) + prev - present(i));
    }
    block.push(present(9));
    block.extend(consts(o, &last_bytes(43)));
    let kd = hash_block(o, &mut msgs, &sa, block);
    let k = ed::reduce_l(o, &kd);

    // 7a: amount = encrypted amount xor Keccak("amount" || k), z = Hs("commitment_mask" || k)
    let g7a = gate(o, sa.clone() * r.flags[4].clone());
    let g7b = gate(o, (sa.clone() - g7a.clone()) * r.flags[5].clone());
    let pd = hash(o, &mut msgs, &g7a, b"amount", &k);
    for i in 0..8 {
        msgs.push(Msg { bus: XOR_BUS, fields: vec![r.content[ENC_AMOUNT + i].clone(), pd[i].clone(), r.amount[i].clone()], gate: g7a.clone() });
    }
    let cd = hash(o, &mut msgs, &g7a, b"commitment_mask", &k);
    let cm = ed::reduce_l(o, &cd);
    gated_eq(o, "7a.2 (commitment mask)", &g7a, &r.mask, &cm);

    // 7b: z + Hs(k) = enc_mask, a + Hs(Hs(k)) = enc_amount mod l, z canonical
    let fd = hash(o, &mut msgs, &g7b, b"", &k);
    let f = ed::reduce_l(o, &fd);
    let mr = ed::reduce_l(o, &r.mask);
    gated_eq(o, "7b (mask canonical)", &g7b, &r.mask, &mr);
    let zf = o.lin(&[(1, &r.mask), (1, &f)], 0);
    let zf = ed::reduce_l(o, &zf);
    let em = ed::reduce_l(o, &r.content[ENC_MASK_LONG..ENC_MASK_LONG + 32].to_vec());
    gated_eq(o, "7b.1 (mask)", &g7b, &zf, &em);
    let sd2 = hash(o, &mut msgs, &g7b, b"", &f);
    let second = ed::reduce_l(o, &sd2);
    let am = bytes_fe(o, &r.amount);
    let as_ = o.lin(&[(1, &am), (1, &second)], 0);
    let as_ = ed::reduce_l(o, &as_);
    let ea = ed::reduce_l(o, &r.content[ENC_AMOUNT_LONG..ENC_AMOUNT_LONG + 32].to_vec());
    gated_eq(o, "7b.2 (amount)", &g7b, &as_, &ea);

    // 6. x = k + s
    let s = o.alloc_bytes(h.map(|h| h.s.to_vec()), 32);
    let ks = o.lin(&[(1, &k), (1, &s)], 0);
    let ks = ed::reduce_l(o, &ks);
    gated_eq(o, "6 (x = k + s)", &s2, &ks, &r.x);

    // 9. m
    let mm = o.alloc_bytes(h.map(|h| h.major_minor.to_vec()), 8);
    let mm_fe = bytes_fe(o, &mm);
    let zb = ed::zero_flag(o, &mm_fe);
    let gsub = gate(o, s2.clone() * (one.clone() - zb.clone()));
    let subd = hash(o, &mut msgs, &gsub, b"SubAddr\0", &[view.clone(), mm].concat());
    let m_raw = ed::reduce_l(o, &subd);
    let zeros = consts(o, &[0u8; 32]);
    let m = o.select(&zb, &zeros, &m_raw);

    // 8. the keys from the seed bytes: one scheme
    let mym = o.alloc_bit(h.map(|h| h.mymonero));
    let kh = o.alloc_bit(h.map(|h| h.keccak_seed));
    let poly = o.alloc_bit(h.map(|h| h.polyseed));
    let trez = o.alloc_bit(h.map(|h| h.trezor));
    let cake = o.alloc_bit(h.map(|h| h.cake));
    let bits = [&mym, &kh, &poly, &trez, &cake];
    for i in 0..bits.len() {
        for j in i + 1..bits.len() {
            o.assert_t_eq(&(bits[i].clone() * bits[j].clone()), &zero);
        }
    }
    o.assert_t_eq(&(s2.clone() * (mym.clone() + kh + poly.clone() + trez.clone() + cake.clone())), &s2);
    let gp = gate(o, s2.clone() * poly.clone());
    let gt = gate(o, s2.clone() * trez.clone());
    let gc = gate(o, s2.clone() * cake.clone());
    let gk = gate(o, s2.clone() - gp.clone() - gt.clone() - gc.clone());
    let seed = o.alloc_bytes(h.map(|h| h.seed.to_vec()), SEED_BYTES);
    let (pw, salt) = (seed[..32].to_vec(), seed[32..64].to_vec());

    // ledger, wallet2 hashed: Keccak(seed); mymonero hashes 16 bytes, the pad byte follows them
    let mut seed16 = pw[..16].to_vec();
    seed16.push(one.clone());
    seed16.resize(32, zero.clone());
    let sb = o.select(&mym, &seed16, &pw);
    let mut block = sb;
    block.push(one.clone() - mym.clone());
    block.extend(consts(o, &last_bytes(33)));
    let sd = hash_block(o, &mut msgs, &gk, block);

    // polyseed: PBKDF2-HMAC-SHA256(password, salt, 10000), the HMAC key states from the SHA-256 table
    // the HMAC key, 32 bytes: polyseed's password or cake's c_par; its pads through the XOR table
    let key = o.select(&cake, &salt, &pw);
    let gpc = gate(o, gp.clone() + gc.clone());
    let pads = h.map(|h| {
        let at = if h.cake { 32 } else { 0 };
        pbkdf2::key_blocks(h.seed[at..at + 32].try_into().unwrap())
    });
    let kx = o.alloc_bytes(pads.map(|p| p.0[..32].to_vec()), 32);
    let ko = o.alloc_bytes(pads.map(|p| p.1[..32].to_vec()), 32);
    for i in 0..32 {
        msgs.push(Msg { bus: XOR_BUS, fields: vec![key[i].clone(), o.tconst(0x36), kx[i].clone()], gate: gpc.clone() });
        msgs.push(Msg { bus: XOR_BUS, fields: vec![key[i].clone(), o.tconst(0x5c), ko[i].clone()], gate: gpc.clone() });
    }
    let states = h.map(|h| pbkdf2::states(h.seed[..32].try_into().unwrap()));
    let words_halves = |v: &[u32; 8]| v.iter().flat_map(|&w| [(w & 0xffff) as i64, (w >> 16) as i64]).collect::<Vec<i64>>();
    let is = o.alloc_raw(states.map(|s| words_halves(&s.0)), 16);
    let os = o.alloc_raw(states.map(|s| words_halves(&s.1)), 16);
    let iv: Vec<O::T> = sha256::IV.iter().flat_map(|&w| [o.tconst((w & 0xffff) as i64), o.tconst((w >> 16) as i64)]).collect();
    for (key, pad, st) in [(&kx, 0x36u8, &is), (&ko, 0x5c, &os)] {
        let mut block = be_halves(o, key);
        block.extend(be_halves(o, &consts(o, &[pad; 32])));
        msgs.push(Msg { bus: sha256::BUS, fields: [iv.clone(), block, st.clone()].concat(), gate: gp.clone() });
    }
    let pout = o.alloc_bytes(h.map(|h| h.pbkdf2_out.to_vec()), 32);
    msgs.push(Msg { bus: pbkdf2::BUS, fields: [is, os, be_halves(o, &salt), pout.clone()].concat(), gate: gp.clone() });

    // trezor: SHA-512 of the 192 seed bytes, two compressions; the first 32 digest bytes
    let iv512: Vec<O::T> = word_quarters(&sha512::IV).into_iter().map(|q| o.tconst(q)).collect();
    let mid = o.alloc_raw(h.map(|h| word_quarters(&h.sha512_mid)), 32);
    msgs.push(Msg { bus: sha512::BUS, fields: [iv512, be_quarters(o, &seed[..128]), mid.clone()].concat(), gate: gt.clone() });
    let pad = sha512::jobs(&[0u8; SEED_BYTES]).0[1].m;
    let mut last = seed[128..].to_vec();
    last.extend(consts(o, &pad.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>()[64..]));
    let td = o.alloc_bytes(h.map(|h| h.sha512_out[..4].iter().flat_map(|w| w.to_be_bytes()).collect()), 32);
    let rest = o.alloc_raw(h.map(|h| word_quarters(&h.sha512_out[4..])), 16);
    msgs.push(Msg { bus: sha512::BUS, fields: [mid, be_quarters(o, &last), be_quarters(o, &td), rest].concat(), gate: gt.clone() });

    // cake: k_par G through the secp table, compressed; HMAC-SHA512(c_par, that || 0000); k = k_par + tweak mod n
    let ch = h.map(|h| h.cake_hints.clone());
    let mut kp_le: Vec<O::T> = pw.iter().rev().cloned().collect();
    let one_fe = { let mut v = vec![one.clone()]; v.resize(32, zero.clone()); v };
    kp_le = o.select(&cake, &kp_le, &one_fe);
    o.canonical_mod(&SECP_N, &kp_le);
    nonzero_bytes(o, &gc, &kp_le);
    let pt = o.alloc_raw(ch.as_ref().map(|c| [c.point.x.clone(), c.point.y.clone(), c.point.z.clone()].concat()), 96);
    msgs.push(Msg { bus: secp::BUS, fields: [kp_le.clone(), pt.clone()].concat(), gate: gc.clone() });
    let (px, py, pz) = (pt[..32].to_vec(), pt[32..64].to_vec(), pt[64..].to_vec());
    // on rows that are not cake the point is (0 : 1 : 0); take Z = 1 there so the inverse exists
    let pz = o.select(&cake, &pz, &one_fe);
    let zi_v = ch.as_ref().map(|c| {
        let p = secp::p();
        let z = if h.unwrap().cake { secp::value_mod(&SECP_P, &c.point.z) } else { BigUint::from(1u8) };
        z.modpow(&(&p - BigUint::from(2u8)), &p)
    });
    let zi = o.alloc_bytes(zi_v.map(|v| crate::field25519::to_bytes::<32>(&v).to_vec()), 32);
    let t = o.mul_mod(&SECP_P, &pz, &zi);
    o.canonical_mod(&SECP_P, &t);
    gated_eq(o, "8g (Z has an inverse)", &one, &t, &one_fe);
    let x = o.mul_mod(&SECP_P, &px, &zi);
    o.canonical_mod(&SECP_P, &x);
    let y = o.mul_mod(&SECP_P, &py, &zi);
    o.canonical_mod(&SECP_P, &y);
    let odd = o.parity(&y);
    let mut msg = vec![odd + o.tconst(2)];
    msg.extend(x.iter().rev().cloned());
    msg.extend(consts(o, &[0u8; 4]));
    let ist = o.alloc_raw(ch.as_ref().map(|c| word_quarters(&c.istate)), 32);
    let ost = o.alloc_raw(ch.as_ref().map(|c| word_quarters(&c.ostate)), 32);
    let iv512: Vec<O::T> = word_quarters(&sha512::IV).into_iter().map(|q| o.tconst(q)).collect();
    for (k, pad, st) in [(&kx, 0x36u8, &ist), (&ko, 0x5c, &ost)] {
        let mut blk = k.clone();
        blk.extend(consts(o, &[pad; 96]));
        msgs.push(Msg { bus: sha512::BUS, fields: [iv512.clone(), be_quarters(o, &blk), st.clone()].concat(), gate: gc.clone() });
    }
    let inner = o.alloc_bytes(ch.as_ref().map(|c| c.inner.to_vec()), 64);
    let mut blk = msg;
    blk.extend(consts(o, &padding(37)));
    msgs.push(Msg { bus: sha512::BUS, fields: [ist, be_quarters(o, &blk), be_quarters(o, &inner)].concat(), gate: gc.clone() });
    let tw = o.alloc_bytes(ch.as_ref().map(|c| c.mac[..4].iter().flat_map(|w| w.to_be_bytes()).collect()), 32);
    let mrest = o.alloc_raw(ch.as_ref().map(|c| word_quarters(&c.mac[4..])), 16);
    let mut blk = inner.clone();
    blk.extend(consts(o, &padding(64)));
    msgs.push(Msg { bus: sha512::BUS, fields: [ost, be_quarters(o, &blk), be_quarters(o, &tw), mrest].concat(), gate: gc.clone() });
    // the tweak is below n (libsecp256k1 refuses it otherwise), and k = k_par + tweak mod n is not zero
    let zero_fe = consts(o, &[0u8; 32]);
    let tw_le: Vec<O::T> = tw.iter().rev().cloned().collect();
    let tw_le = o.select(&cake, &tw_le, &zero_fe);
    o.canonical_mod(&SECP_N, &tw_le);
    let sum = o.lin(&[(1, &kp_le), (1, &tw_le)], 0);
    let one_n = o.konst(&crate::field25519::limbs_of(&BigUint::from(1u8)).to_vec());
    let k_le = o.mul_mod(&SECP_N, &sum, &one_n);
    o.canonical_mod(&SECP_N, &k_le);
    nonzero_bytes(o, &gc, &k_le);
    // libsecp256k1 gives k big-endian, and the spec reads those bytes as little-endian
    let k_be: Vec<O::T> = k_le.iter().rev().cloned().collect();

    let st = o.select(&trez, &td, &sd);
    let st = o.select(&cake, &k_be, &st);
    let src = o.select(&poly, &pout, &st);
    let spend = ed::reduce_l(o, &src);
    let vin = o.select(&mym, &sd, &spend);
    let vd = hash(o, &mut msgs, &s2, b"", &vin);
    let vr = ed::reduce_l(o, &vd);
    gated_eq(o, "8 (view key)", &s2, &vr, &view);

    // 10. s = sk_spend + m
    let sm = o.lin(&[(1, &spend), (1, &m)], 0);
    let sm = ed::reduce_l(o, &sm);
    gated_eq(o, "10 (s = spend + m)", &s2, &sm, &s);
    msgs
}

/// The x of decompression for encoded R, as dalek computes it; None if R is not a point.
pub fn decompress_native(r: &[u8; 32]) -> Option<(BigUint, BigUint)> {
    let p = crate::field25519::modulus();
    let mut yb = *r;
    yb[31] &= 0x7f;
    let y = BigUint::from_bytes_le(&yb) % &p;
    let x0 = ed::even_root(&y)?;
    let x = if r[31] >> 7 == 1 { (&p - x0) % &p } else { x0 };
    Some((x, y))
}
