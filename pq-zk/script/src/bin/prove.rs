//! pq-prove <witness.json> <proof file> [core|compressed]: makes the STARK proof of one migration.
//! Prints cycles, prove time, proof size and verify time, as key: value lines.
use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{ProvingKey, SP1Stdin};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        eprintln!("usage: pq-prove <witness.json> <proof file> [core|compressed]");
        std::process::exit(2);
    }
    let mode = args.get(3).map(String::as_str).unwrap_or("compressed");
    let input = pq_zk_tools::read_input(&args[1]).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    if let Err(e) = pq_relation::relation(&input) {
        eprintln!("the relation does not hold, no proof made: {e}");
        std::process::exit(1);
    }
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);

    let client = ProverClient::builder().cpu().build();
    let (_, report) = client.execute(pq_zk_tools::ELF, stdin.clone()).run().expect("execution failed");
    println!("cycles: {}", report.total_instruction_count());

    let start = std::time::Instant::now();
    let pk = client.setup(pq_zk_tools::ELF).expect("setup failed");
    println!("setup_ms: {}", start.elapsed().as_millis());

    let start = std::time::Instant::now();
    let request = client.prove(&pk, stdin);
    let proof = match mode {
        "core" => request.core().run(),
        "compressed" => request.compressed().run(),
        other => {
            eprintln!("mode must be core or compressed (STARKs only; the groth16/plonk wraps are not post-quantum), not {other}");
            std::process::exit(2);
        }
    }
    .expect("proving failed");
    println!("mode: {mode}");
    println!("prove_ms: {}", start.elapsed().as_millis());

    let start = std::time::Instant::now();
    client.verify(&proof, pk.verifying_key(), None).expect("the new proof does not verify");
    println!("verify_ms: {}", start.elapsed().as_millis());

    proof.save(&args[2]).expect("saving the proof failed");
    let size = std::fs::metadata(&args[2]).map(|m| m.len()).unwrap_or(0);
    println!("proof_bytes: {size}");
    println!("public_values: {}", hex::encode(proof.public_values.to_vec()));
}
