//! pq-verify <proof file>: checks a proof against the verifying key of the built-in guest program. monerod runs this
//! for every STARK it is given. On success, exit 0 and one line:
//!   migration: "OK <legacy_root> <key_image> <pq_owner_commitment> <pq_amount_commitment> <path> <verify_ms>"
//!   transfer:  "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)... <verify_ms>"
use pq_relation::GuestPublic;
use sp1_sdk::blocking::{Prover, ProverClient};
use sp1_sdk::{ProvingKey, SP1ProofWithPublicValues};

fn fail(why: String) -> ! {
    println!("FAIL {why}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: pq-verify <proof file>");
        std::process::exit(2);
    }
    let proof = SP1ProofWithPublicValues::load(&args[1]).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    if !matches!(proof.proof, sp1_sdk::SP1Proof::Core(_) | sp1_sdk::SP1Proof::Compressed(_)) {
        fail("only core and compressed STARK proofs are accepted".into());
    }
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
    let start = std::time::Instant::now();
    if let Err(e) = client.verify(&proof, pk.verifying_key(), None) {
        fail(e.to_string());
    }
    let ms = start.elapsed().as_millis();
    match GuestPublic::from_bytes(&proof.public_values.to_vec()) {
        Some(GuestPublic::Migration(p)) => println!(
            "OK {} {} {} {} {} {ms}",
            hex::encode(p.legacy_root),
            hex::encode(p.statement_key_image),
            hex::encode(p.pq_owner_commitment),
            hex::encode(p.pq_amount_commitment),
            p.path
        ),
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
