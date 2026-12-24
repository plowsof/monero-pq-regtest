//! pq-verify <proof file> [--sdk]: a block proof (PQB1) is handed to pq-block-verify next to this binary. Otherwise checks a proof (zstd-compressed, as pq-wallet and pq-prove make them, or not) against the verifying key of the built-in guest program. monerod
//! runs this for every STARK it is given. On success, exit 0 and one line:
//!   migration: "OK <legacy_root> <key_image> <pq_owner_commitment> <pq_amount_commitment> <path> <verify_ms>"
//!   batch:     "OKB <legacy_root> <notes_hash> <n> (<key_image> <pq_owner_commitment> <pq_amount_commitment> <path>)... <verify_ms>"
//!   transfer:  "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)... <verify_ms>"
//!   aggregate: one of the lines above for each proof inside, then "OKA <n> <verify_ms>"
//! A wrong proof: exit 1 and "FAIL <why>". One that could not be checked here: exit 1 and "CANNOT <why>".
//!
//! Compressed proofs are checked with sp1-verifier against the hash of the program's verifying key. Building the
//! full prover client and its keys takes tens of seconds, so the hash is computed once and kept in <this binary>.vkey,
//! keyed by the hash of the program. Core proofs, and --sdk, use the full SDK verifier.
use pq_relation::{keccak, GuestPublic};
use sp1_sdk::blocking::{Prover, ProverClient};
use sp1_sdk::{HashableKey, ProvingKey, SP1Proof};

fn fail(why: String) -> ! {
    println!("FAIL {why}");
    std::process::exit(1);
}

/// The program's verifying key hashes: bincode of the KoalaBear digest (for sp1-verifier) and the u32 digest (what an
/// aggregate names). From the cache file, or (once) from the SDK.
fn vkey_hashes() -> (Vec<u8>, [u32; 8]) {
    let program = hex::encode(keccak(&[pq_zk_tools::ELF.as_ref()]));
    let cache = std::env::current_exe().ok().map(|p| p.with_extension("vkey"));
    if let Some(text) = cache.as_ref().and_then(|c| std::fs::read_to_string(c).ok()) {
        let f: Vec<&str> = text.split_whitespace().collect();
        if f.len() == 3 && f[0] == program {
            if let (Ok(h), Ok(u)) = (hex::decode(f[1]), hex::decode(f[2])) {
                if u.len() == 32 {
                    let mut words = [0u32; 8];
                    for (i, w) in words.iter_mut().enumerate() {
                        *w = u32::from_le_bytes(u[4 * i..4 * i + 4].try_into().unwrap());
                    }
                    return (h, words);
                }
            }
        }
    }
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
    let hash = bincode::serialize(&pk.verifying_key().hash_koalabear()).expect("vkey hash");
    let words = pk.verifying_key().hash_u32();
    if let Some(c) = cache {
        let u: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let _ = std::fs::write(c, format!("{program} {} {}\n", hex::encode(&hash), hex::encode(u)));
    }
    (hash, words)
}

fn vkey_hash() -> Vec<u8> {
    vkey_hashes().0
}

fn vkey_u32() -> [u32; 8] {
    vkey_hashes().1
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args.len() > 3 || (args.len() == 3 && args[2] != "--sdk") {
        eprintln!("usage: pq-verify <proof file> [--sdk]");
        std::process::exit(2);
    }
    let file = std::fs::read(&args[1]).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    // a block proof (dedicated transfer proofs folded into one): pq-block-verify, next to this binary, checks it
    if file.starts_with(b"PQB1") {
        let exe = std::env::current_exe().unwrap_or_else(|e| fail(e.to_string()));
        let tool = exe.with_file_name("pq-block-verify");
        let out = std::process::Command::new(&tool)
            .arg(&args[1])
            .output()
            .unwrap_or_else(|e| {
                println!("CANNOT run {}: {e}", tool.display());
                std::process::exit(1)
            });
        print!("{}", String::from_utf8_lossy(&out.stdout));
        std::process::exit(if out.status.success() { 0 } else { 1 });
    }
    // a transfer proved with the dedicated STARK
    if pq_p3_transfer::prover::is_proof(&file) {
        let start = std::time::Instant::now();
        let public = pq_p3_transfer::prover::verify(&file).unwrap_or_else(|e| fail(e));
        let ms = start.elapsed().as_millis();
        match line(&GuestPublic::Transfer(public)) {
            Some(l) => println!("{l} {ms}"),
            None => fail("public values of an unknown shape".into()),
        }
        return;
    }
    // migrations proved with our own STARK
    // migrations proved with our own STARK; a polyseed derivation may come in segments, bundled with the proof
    if file.starts_with(pq_p3_migration::prover::MAGIC) || file.starts_with(pq_p3_migration::segment::BUNDLE_MAGIC) {
        let start = std::time::Instant::now();
        let public = pq_p3_migration::segment::verify_any(&file, &pq_p3_migration::prover::Settings::default())
            .unwrap_or_else(|e| fail(e));
        let ms = start.elapsed().as_millis();
        // one migration bound to no notes is what pq-prove makes: the line of one migration
        let public = if public.items.len() == 1 && public.notes_hash == [0; 32] {
            GuestPublic::Migration(public.items[0].clone())
        } else {
            GuestPublic::MigrationBatch(public)
        };
        match line(&public) {
            Some(l) => println!("{l} {ms}"),
            None => fail("public values of an unknown shape".into()),
        }
        return;
    }
    let proof = pq_zk_tools::proof_from_bytes(&file).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    let public = proof.public_values.to_vec();
    let start = std::time::Instant::now();
    match &proof.proof {
        SP1Proof::Compressed(_) if args.len() == 2 => {
            let hash = vkey_hash();
            let start = std::time::Instant::now();
            let bytes = bincode::serialize(&proof.proof).unwrap_or_else(|e| fail(e.to_string()));
            if let Err(e) = sp1_verifier::compressed::SP1CompressedVerifierRaw::verify_with_public_values(&bytes, &public, &hash) {
                fail(e.to_string());
            }
            eprintln!("pq-verify: check {} ms", start.elapsed().as_millis());
        }
        SP1Proof::Core(_) | SP1Proof::Compressed(_) => {
            let client = ProverClient::builder().cpu().build();
            let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
            if let Err(e) = client.verify(&proof, pk.verifying_key(), None) {
                fail(e.to_string());
            }
        }
        _ => fail("only core and compressed STARK proofs are accepted".into()),
    }
    let ms = start.elapsed().as_millis();
    match GuestPublic::from_bytes(&public) {
        Some(GuestPublic::Aggregate(a)) => {
            // the proofs inside must be of this very program
            if a.vk != vkey_u32() {
                fail("the aggregate checks proofs of another program".into());
            }
            for item in &a.items {
                match GuestPublic::from_bytes(item).as_ref().and_then(line) {
                    Some(l) => println!("{l} {ms}"),
                    None => fail("an aggregated proof has public values of an unknown shape".into()),
                }
            }
            println!("OKA {} {ms}", a.items.len());
        }
        Some(p) => match line(&p) {
            Some(l) => println!("{l} {ms}"),
            None => fail("public values of an unknown shape".into()),
        },
        None => fail("public values of an unknown shape".into()),
    }
}

/// The line monerod reads for one proved statement (without the time).
fn line(p: &GuestPublic) -> Option<String> {
    Some(match p {
        GuestPublic::Migration(p) => format!(
            "OK {} {} {} {} {}",
            hex::encode(p.legacy_root),
            hex::encode(p.statement_key_image),
            hex::encode(p.pq_owner_commitment),
            hex::encode(p.pq_amount_commitment),
            p.path
        ),
        GuestPublic::MigrationBatch(b) => {
            let mut line = format!("OKB {} {} {}", hex::encode(b.legacy_root), hex::encode(b.notes_hash), b.items.len());
            for p in &b.items {
                line += &format!(
                    " {} {} {} {}",
                    hex::encode(p.statement_key_image),
                    hex::encode(p.pq_owner_commitment),
                    hex::encode(p.pq_amount_commitment),
                    p.path
                );
            }
            line
        }
        GuestPublic::Transfer(t) => {
            let mut line = format!("OKT {} {} {} {}", hex::encode(t.pq_root), t.fee, hex::encode(t.notes_hash), t.key_images.len());
            for k in &t.key_images {
                line += &format!(" {}", hex::encode(k));
            }
            line += &format!(" {}", t.outputs.len());
            for (o, a) in &t.outputs {
                line += &format!(" {} {}", hex::encode(o), hex::encode(a));
            }
            line
        }
        GuestPublic::Aggregate(_) => return None,
    })
}
