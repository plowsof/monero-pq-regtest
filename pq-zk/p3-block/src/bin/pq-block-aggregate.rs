//! pq-block-aggregate <out request.json> <request.json>...: one block proof for many dedicated transfers. Each input
//! is a request pq-wallet saved (`--save-request FILE --no-submit`) for pq_submit_transfer. The output is a request
//! for pq_submit_aggregate whose proof is a block proof file (PQB1): the transfers' statements and one proof that
//! checks every transfer proof (Plonky3 recursion), with the notes of each.
use pq_p3_block::*;
use serde_json::{json, Value};

fn die(why: impl std::fmt::Display) -> ! {
    eprintln!("pq-block-aggregate: {why}");
    std::process::exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        die("usage: pq-block-aggregate <out request.json> <request.json>...");
    }
    let mut leaves = Vec::new();
    let mut publics = Vec::new();
    let mut items = Vec::new();
    let mut inner = 0usize;
    for path in &args[2..] {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let request: Value = serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let params = if request.get("params").is_some() { &request["params"] } else { &request };
        let proof = params["proof"].as_str().unwrap_or_else(|| die(format!("{path}: no proof")));
        let bytes = hex::decode(proof).unwrap_or_else(|e| die(format!("{path}: {e}")));
        inner += bytes.len();
        publics.push(pq_p3_transfer::prover::verify(&bytes).unwrap_or_else(|e| die(format!("{path}: {e}"))));
        leaves.push(Leaf::from_bytes(&bytes).unwrap_or_else(|e| die(format!("{path}: {e}"))));
        items.push(json!({"notes": params["notes"].clone()}));
    }
    let start = std::time::Instant::now();
    let root = prove_block(&leaves, &mut |s| eprintln!("  {s}")).unwrap_or_else(|e| die(e));
    let proof = root.proof_bytes().unwrap_or_else(|e| die(e));
    let file = block_file(&publics, &proof);
    let request = json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_aggregate",
                         "params": {"proof": hex::encode(&file), "items": items}});
    std::fs::write(&args[1], request.to_string()).unwrap_or_else(|e| die(e));
    println!("aggregated: {}", leaves.len());
    println!("inner_proof_bytes: {inner}");
    println!("block_proof_bytes: {} ({} with the statements)", proof.len(), file.len());
    println!("prove_ms: {}", start.elapsed().as_millis());
}
