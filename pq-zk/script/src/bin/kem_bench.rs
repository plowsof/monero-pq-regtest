//! pq-kem-bench [runs]: ML-KEM-512, -768 and -1024 for the notes of PQ outputs. Sizes, and median times on one
//! thread of: key generation from the wallet seed, making a note (encapsulate + encrypt) and reading a note
//! (decapsulate + MAC check: a wallet does this for every PQ output when it scans).
//! The note is ciphertext || 72-byte body || 16-byte MAC, one per output (the old layout). Then the notes pq-wallet
//! writes now (pq_zk_tools::notes): one ML-KEM-768 ciphertext per transfer and 8 bytes per output, made and scanned
//! for a 2-output transfer (payment and change) by a wallet that owns neither output, the recipient and the payer.
use ml_kem::{Decapsulate, KeyExport, Seed, B32};
use pq_relation::keccak;
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time<F: FnMut()>(runs: usize, mut f: F) -> f64 {
    median((0..runs).map(|_| {
        let t = Instant::now();
        f();
        t.elapsed().as_secs_f64() * 1e6
    }).collect())
}

macro_rules! bench {
    ($name:expr, $level:expr, $m:ident, $runs:expr) => {{
        use ml_kem::$m::{Ciphertext, DecapsulationKey, EncapsulationKey};
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&keccak(&[b"pq_kem_d", b"bench"]));
        seed[32..].copy_from_slice(&keccak(&[b"pq_kem_z", b"bench"]));
        let dk = DecapsulationKey::from_seed(Seed::from(seed));
        let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
        let keygen = time($runs, || {
            std::hint::black_box(DecapsulationKey::from_seed(Seed::from(seed)).encapsulation_key().to_bytes());
        });
        let mut ct_len = 0;
        let mut note = Vec::new();
        let make = time($runs, || {
            let key: ml_kem::Key<EncapsulationKey> = ek_bytes.as_slice().try_into().unwrap();
            let ek = EncapsulationKey::new(&key).unwrap();
            let (ct, shared) = ek.encapsulate_deterministic(&B32::from([7u8; 32]));
            let key = keccak(&[b"pq_note_key", shared.as_slice()]);
            let body = [1u8; 72];
            let tag = keccak(&[b"pq_note_mac", &key, &body]);
            ct_len = ct.as_slice().len();
            note = [ct.as_slice(), &body, &tag[..16]].concat();
        });
        let read = time($runs, || {
            let ct: Ciphertext = note[..ct_len].try_into().unwrap();
            let shared = dk.decapsulate(&ct);
            let key = keccak(&[b"pq_note_key", shared.as_slice()]);
            std::hint::black_box(keccak(&[b"pq_note_mac", &key, &note[ct_len..ct_len + 72]]));
        });
        println!(
            "{:<12} {:>5} {:>9} {:>9} {:>9} {:>11} {:>10.1} {:>10.1} {:>10.1} {:>12.1}",
            $name, $level, ek_bytes.len(), ct_len, note.len(), 32 + ek_bytes.len() + 4,
            keygen, make, read, read // 1000 notes x read us = ms
        );
    }};
}

fn main() {
    let runs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(2000);
    println!("ML-KEM for PQ output notes, {runs} runs, medians, one thread");
    println!(
        "{:<12} {:>5} {:>9} {:>9} {:>9} {:>11} {:>10} {:>10} {:>10} {:>12}",
        "kem", "NIST", "ek bytes", "ct bytes", "note B", "address B", "keygen us", "make us", "read us", "scan 1k ms"
    );
    bench!("ML-KEM-512", 1, ml_kem_512, runs);
    bench!("ML-KEM-768", 3, ml_kem_768, runs);
    bench!("ML-KEM-1024", 5, ml_kem_1024, runs);
    transfer_notes(runs);
}

fn transfer_notes(runs: usize) {
    use ml_kem::ml_kem_768::DecapsulationKey;
    use pq_relation::transfer as tr;
    use pq_zk_tools::notes::{make, scan, To};
    let wallet = |tag: &[u8]| {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&keccak(&[b"pq_kem_d", tag]));
        seed[32..].copy_from_slice(&keccak(&[b"pq_kem_z", tag]));
        let dk = DecapsulationKey::from_seed(Seed::from(seed));
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        (dk, ek, keccak(&[b"self", tag]), tr::apk(&keccak(&[b"k", tag])))
    };
    let (adk, _, aself, aapk) = wallet(b"payer");
    let (bdk, bek, bself, bapk) = wallet(b"recipient");
    let (cdk, _, cself, capk) = wallet(b"other");
    let outs = [(To::Recipient, 40), (To::Payer, 7)];
    let made = time(runs, || {
        std::hint::black_box(make(&bek, &aself, &outs, [7; 32]).unwrap());
    });
    let (notes, opened) = make(&bek, &aself, &outs, [7; 32]).unwrap();
    let chain: Vec<(&[u8], [u8; 32], [u8; 32])> = notes
        .iter()
        .zip(&opened)
        .zip([bapk, aapk])
        .map(|((n, o), apk)| (n.as_slice(), tr::owner_commitment(&apk, &o.rho), tr::amount_commitment(o.amount, &o.randomness)))
        .collect();
    assert_eq!(scan(&bdk, &bself, &bapk, &chain).len(), 1);
    assert_eq!(scan(&adk, &aself, &aapk, &chain).len(), 1);
    let other = time(runs, || {
        std::hint::black_box(scan(&cdk, &cself, &capk, &chain));
    });
    let mine = time(runs, || {
        std::hint::black_box(scan(&bdk, &bself, &bapk, &chain));
    });
    let sizes: Vec<usize> = notes.iter().map(Vec::len).collect();
    println!();
    println!("Notes as pq-wallet writes them: one ML-KEM-768 ciphertext per transfer, 8 bytes an output");
    println!("2-output transfer (payment + change): notes {:?} = {} bytes (old layout: 2 x 1176 = 2352)", sizes, sizes.iter().sum::<usize>());
    println!("make the notes: {made:.1} us; scan, not ours: {other:.1} us; scan, ours: {mine:.1} us");
}
