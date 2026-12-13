//! pq-keygen <scheme> [seed_derived hex]: the legacy keys and address a seed of that scheme gives (equation 8).
//! Without seed bytes, random ones. Regtest test tool: prints secrets.
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(scheme) = args.get(1).and_then(|n| pq_relation::kdf::scheme_from_name(n)) else {
        eprintln!("usage: pq-keygen ledger|mymonero|trezor|polyseed|wallet2_electrum_hashed|cake [seed_derived hex]");
        std::process::exit(2);
    };
    let len = pq_relation::kdf::seed_len(scheme).unwrap();
    for _attempt in 0..100 {
        let seed = match args.get(2) {
            Some(h) => hex::decode(h).expect("seed_derived must be hex"),
            None => {
                let mut b = vec![0u8; len];
                std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("/dev/urandom");
                b
            }
        };
        if let Some((spend, view)) = pq_relation::kdf::derive_keys(scheme, &seed) {
            println!("scheme: {}", pq_relation::kdf::scheme_name(scheme));
            println!("seed_derived: {}", hex::encode(&seed));
            println!("sk_spend: {}", hex::encode(spend));
            println!("sk_view: {}", hex::encode(view));
            println!("address: {}", pq_relation::address::address(&spend, &view));
            return;
        }
        if args.get(2).is_some() {
            break;
        }
    }
    eprintln!("these seed bytes give no key for this scheme");
    std::process::exit(1);
}
