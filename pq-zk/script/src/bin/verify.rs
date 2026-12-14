//! pq-verify <proof file> [--sdk]: checks a proof (zstd-compressed, as pq-wallet and pq-prove make them, or not) against the verifying key of the built-in guest program. monerod
//! runs this for every STARK it is given. On success, exit 0 and one line:
//!   migration: "OK <legacy_root> <key_image> <pq_owner_commitment> <pq_amount_commitment> <path> <verify_ms>"
//!   batch:     "OKB <legacy_root> <notes_hash> <n> (<key_image> <pq_owner_commitment> <pq_amount_commitment> <path>)... <verify_ms>"
//!   transfer:  "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)... <verify_ms>"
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

/// bincode of the program's vkey hash, from the cache file or (once) from the SDK.
fn vkey_hash() -> Vec<u8> {
    let program = hex::encode(keccak(&[pq_zk_tools::ELF.as_ref()]));
    let cache = std::env::current_exe().ok().map(|p| p.with_extension("vkey"));
    if let Some(text) = cache.as_ref().and_then(|c| std::fs::read_to_string(c).ok()) {
        if let Some((prog, hash)) = text.trim().split_once(' ') {
            if prog == program {
                if let Ok(h) = hex::decode(hash) {
                    return h;
                }
            }
        }
    }
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
    let hash = bincode::serialize(&pk.verifying_key().hash_koalabear()).expect("vkey hash");
    if let Some(c) = cache {
        let _ = std::fs::write(c, format!("{program} {}\n", hex::encode(&hash)));
    }
    hash
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args.len() > 3 || (args.len() == 3 && args[2] != "--sdk") {
        eprintln!("usage: pq-verify <proof file> [--sdk]");
        std::process::exit(2);
    }
    let proof = pq_zk_tools::read_proof(&args[1]).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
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
        Some(GuestPublic::Migration(p)) => println!(
            "OK {} {} {} {} {} {ms}",
            hex::encode(p.legacy_root),
            hex::encode(p.statement_key_image),
            hex::encode(p.pq_owner_commitment),
            hex::encode(p.pq_amount_commitment),
            p.path
        ),
        Some(GuestPublic::MigrationBatch(b)) => {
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
            println!("{line} {ms}");
        }
        Some(GuestPublic::Transfer(t)) => {
            let mut line = format!("OKT {} {} {} {}", hex::encode(t.pq_root), t.fee, hex::encode(t.notes_hash), t.key_images.len());
            for k in &t.key_images {
                line += &format!(" {}", hex::encode(k));
            }
            line += &format!(" {}", t.outputs.len());
            for (o, a) in &t.outputs {
                line += &format!(" {} {}", hex::encode(o), hex::encode(a));
            }
            println!("{line} {ms}");
        }
        None => fail("public values of an unknown shape".into()),
    }
}
