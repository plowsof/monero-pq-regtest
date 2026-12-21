//! pq-block-aggregate <out request.json> <request.json>...: one block proof for many transfers. Each input is a
//! request pq-wallet saved (`--save-request FILE --no-submit`) for pq_submit_transfer. The output is a request for
//! pq_submit_aggregate whose proof is a block proof file (PQB1): the transfers' statements and one proof that checks
//! every transfer proof (a BLAKE2s recursion circuit, pq_p3_transfer::block), with the notes of each.
use pq_p3_transfer::block;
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
    let mut proofs = Vec::new();
    let mut items = Vec::new();
    for path in &args[2..] {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let request: Value = serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let params = if request.get("params").is_some() { &request["params"] } else { &request };
        let proof = params["proof"].as_str().unwrap_or_else(|| die(format!("{path}: no proof")));
        proofs.push(hex::decode(proof).unwrap_or_else(|e| die(format!("{path}: {e}"))));
        items.push(json!({"notes": params["notes"].clone()}));
    }
    let inner: usize = proofs.iter().map(Vec::len).sum();
    let start = std::time::Instant::now();
    let proved = block::prove(&proofs, &mut |s| eprintln!("  {s}")).unwrap_or_else(|e| die(e));
    let ms = start.elapsed().as_millis();
    let file = block::block_file(&proved.publics, &proved.proof);
    let request = json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_aggregate",
                         "params": {"proof": hex::encode(&file), "items": items}});
    std::fs::write(&args[1], request.to_string()).unwrap_or_else(|e| die(e));
    println!("aggregated: {}", proofs.len());
    println!("inner_proof_bytes: {inner}");
    println!("block_proof_bytes: {} ({} with the statements)", proved.proof.len(), file.len());
    println!("prove_ms: {ms}");
}
