//! pq-kem-bench [runs]: ML-KEM-512, -768 and -1024 for the notes of PQ outputs. Sizes, and median times on one
//! thread of: key generation from the wallet seed, making a note (encapsulate + encrypt) and reading a note
//! (decapsulate + MAC check: a wallet does this for every PQ output when it scans).
//! The note is ciphertext || 72-byte body || 16-byte MAC, one per output (the old layout). Then the notes pq-wallet
//! writes now (pq_zk_tools::jamtis): one X-Wing ciphertext per transfer, a header, and 11 bytes per output, made and
//! scanned for a 2-output transfer (payment and change).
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
    use pq_relation::transfer as tr;
    use pq_zk_tools::jamtis::{decode_address, find_received, make, scan_change, scan_received, Keys, Network, To};
    let (payer, recipient, other) = (Keys::from_master(&[1; 32]), Keys::from_master(&[2; 32]), Keys::from_master(&[3; 32]));
    let to = decode_address(&recipient.view.address_gen().address(0, Network::Main)).unwrap().0;
    let outs = [(To::Recipient, 40), (To::Payer, 7)];
    let made = time(runs, || {
        std::hint::black_box(make(&to, &payer.self_key, &[4; 32], &outs, [7; 64]).unwrap());
    });
    let (notes, opened) = make(&to, &payer.self_key, &[4; 32], &outs, [7; 64]).unwrap();
    let chain: Vec<(&[u8], [u8; 32], [u8; 32])> = notes
        .iter()
        .zip(&opened)
        .zip([recipient.view.apk, payer.view.apk])
        .map(|((n, o), apk)| (n.as_slice(), tr::owner_commitment(&apk, &o.rho), tr::amount_commitment(o.amount, &o.randomness)))
        .collect();
    assert_eq!(scan_received(&recipient.view, &[4; 32], &chain).0.len(), 1);
    assert_eq!(scan_change(&payer.self_key, &payer.view.apk, &[4; 32], &chain).len(), 1);
    let note_refs: Vec<&[u8]> = notes.iter().map(Vec::as_slice).collect();
    let filtered = time(runs, || {
        std::hint::black_box(find_received(&other.view, &note_refs));
    });
    let not_ours = time(runs, || {
        std::hint::black_box(scan_received(&other.view, &[4; 32], &chain));
        std::hint::black_box(scan_change(&other.self_key, &other.view.apk, &[4; 32], &chain));
    });
    let ours = time(runs, || {
        std::hint::black_box(scan_received(&recipient.view, &[4; 32], &chain));
    });
    let sizes: Vec<usize> = notes.iter().map(Vec::len).collect();
    let addr = recipient.view.address_gen().address(0, Network::Main);
    println!();
    println!("Notes as pq-wallet writes them (pq_zk_tools::jamtis): X-Wing (ML-KEM-768 + X25519) once per transfer,");
    println!("a 16-byte encrypted address tag (AES-192 of the 16-byte index), then a 3-byte view tag and 8-byte amount an output");
    println!("2-output transfer (payment + change): notes {:?} = {} bytes (one ML-KEM note an output: 2 x 1176 = 2352)", sizes, sizes.iter().sum::<usize>());
    println!("address: {} characters", addr.len());
    println!("make the notes: {made:.1} us");
    println!("find-received check of a transfer (X-Wing decapsulation + view tags): {filtered:.1} us");
    println!("scan a transfer that is not ours (view tags + self view tags): {not_ours:.1} us");
    println!("scan a transfer that pays us (decapsulate, open, decrypt the address tag): {ours:.1} us");
}
