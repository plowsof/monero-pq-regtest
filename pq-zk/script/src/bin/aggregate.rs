//! pq-aggregate <out request.json> <request.json>...: one STARK for many. Each input is a request pq-wallet saved
//! (`--save-request FILE --no-submit`) for pq_submit_migration or pq_submit_transfer. The output is a request for
//! pq_submit_aggregate: one compressed proof that checks every input proof inside SP1 (deferred proofs), and the
//! notes of each (and the amounts of a migration). This is what a block producer would do: one proof per block, whatever the number of transactions.
use pq_relation::{Aggregate, GuestInput, MAX_AGGREGATE};
use serde_json::{json, Value};

fn die(why: impl std::fmt::Display) -> ! {
    eprintln!("pq-aggregate: {why}");
    std::process::exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        die("usage: pq-aggregate <out request.json> <request.json>...");
    }
    if args.len() - 2 > MAX_AGGREGATE {
        die(format!("at most {MAX_AGGREGATE} proofs"));
    }
    let mut proofs = Vec::new();
    let mut items = Vec::new();
    let mut inner_bytes = 0usize;
    for path in &args[2..] {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let request: Value = serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let params = if request.get("params").is_some() { &request["params"] } else { &request };
        let hex_proof = params["proof"].as_str().unwrap_or_else(|| die(format!("{path}: no proof")));
        let bytes = hex::decode(hex_proof).unwrap_or_else(|e| die(format!("{path}: {e}")));
        inner_bytes += bytes.len();
        let proof = pq_zk_tools::proof_from_bytes(&bytes).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let mut item = json!({"notes": params["notes"].clone()});
        // a migration also shows its amounts
        if let Some(amounts) = params.get("amounts") {
            item["amounts"] = amounts.clone();
        }
        items.push(item);
        proofs.push(proof);
    }
    let input = GuestInput::Aggregate(Aggregate {
        vk: [0; 8], // filled in by prove_with
        items: proofs.iter().map(|p| p.public_values.to_vec()).collect(),
    });
    let (proof, _, stats) = pq_zk_tools::prove_with(&input, "compressed", &proofs).unwrap_or_else(|e| die(e));
    let request = json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_aggregate",
                         "params": {"proof": hex::encode(&proof), "items": items}});
    std::fs::write(&args[1], request.to_string()).unwrap_or_else(|e| die(e));
    println!("aggregated: {}", proofs.len());
    println!("inner_proof_bytes: {inner_bytes}");
    stats.print("compressed");
}
