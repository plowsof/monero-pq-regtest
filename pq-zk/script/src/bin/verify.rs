//! pq-verify <proof file>: checks a migration proof against the verifying key of the built-in guest program.
//! On success prints "OK <legacy_root> <key_image> <pq_owner_commitment> <pq_amount_commitment> <path> <verify_ms>"
//! and exits 0; monerod runs this for every zk migration.
use sp1_sdk::blocking::{Prover, ProverClient};
use sp1_sdk::{ProvingKey, SP1ProofWithPublicValues};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: pq-verify <proof file>");
        std::process::exit(2);
    }
    let proof = match SP1ProofWithPublicValues::load(&args[1]) {
        Ok(p) => p,
        Err(e) => {
            println!("FAIL cannot read the proof: {e}");
            std::process::exit(1);
        }
    };
    if !matches!(proof.proof, sp1_sdk::SP1Proof::Core(_) | sp1_sdk::SP1Proof::Compressed(_)) {
        println!("FAIL only core and compressed STARK proofs are accepted");
        std::process::exit(1);
    }
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
    let start = std::time::Instant::now();
    if let Err(e) = client.verify(&proof, pk.verifying_key(), None) {
        println!("FAIL {e}");
        std::process::exit(1);
    }
    let ms = start.elapsed().as_millis();
    let Some(public) = pq_relation::PublicValues::from_bytes(&proof.public_values.to_vec()) else {
        println!("FAIL public values have the wrong size");
        std::process::exit(1);
    };
    println!(
        "OK {} {} {} {} {} {}",
        hex::encode(public.legacy_root),
        hex::encode(public.statement_key_image),
        hex::encode(public.pq_owner_commitment),
        hex::encode(public.pq_amount_commitment),
        public.path,
        ms
    );
}
