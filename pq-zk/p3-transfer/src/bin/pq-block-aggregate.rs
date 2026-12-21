//! pq-block-aggregate <out request.json> <request.json>...: one block proof for many transfers. Each input is a
//! request pq-wallet saved (`--save-request FILE --no-submit`) for pq_submit_transfer. The output is a request for
//! pq_submit_aggregate whose proof is a block proof file (PQB1): the transfers' statements and one proof that checks
//! every transfer proof (a BLAKE2s recursion circuit, pq_p3_transfer::block), with the notes of each.
//!
//! pq-block-aggregate --serve [--keep K] [--warm N]...: a prover that stays running and keeps the circuit and the
//! prepared prover of the K most recently used numbers of transfers (default 1), so later blocks of that size skip
//! about half the work. It reads one block a line on stdin, `<out request.json> <request.json>...` (paths without
//! spaces), and answers each with the same lines as one run, then `done <out>` or `failed <out>: <why>`. --warm N
//! prepares blocks of N transfers before the first line.
use pq_p3_transfer::block::{self, BlockProver};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn die(why: impl std::fmt::Display) -> ! {
    eprintln!("pq-block-aggregate: {why}");
    std::process::exit(1)
}

/// Proves one block and writes its request; the lines to print, or why it failed.
fn aggregate(bp: &mut BlockProver, out: &str, inputs: &[String]) -> Result<Vec<String>, String> {
    let mut proofs = Vec::new();
    let mut items = Vec::new();
    for path in inputs {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let request: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        let params = if request.get("params").is_some() { &request["params"] } else { &request };
        let proof = params["proof"].as_str().ok_or_else(|| format!("{path}: no proof"))?;
        proofs.push(hex::decode(proof).map_err(|e| format!("{path}: {e}"))?);
        items.push(json!({"notes": params["notes"].clone()}));
    }
    let inner: usize = proofs.iter().map(Vec::len).sum();
    let start = std::time::Instant::now();
    let proved = bp.prove(&proofs, &mut |s| eprintln!("  {s}"))?;
    let ms = start.elapsed().as_millis();
    let file = block::block_file(&proved.publics, &proved.proof);
    let request = json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_aggregate",
                         "params": {"proof": hex::encode(&file), "items": items}});
    std::fs::write(out, request.to_string()).map_err(|e| format!("{out}: {e}"))?;
    Ok(vec![
        format!("aggregated: {}", proofs.len()),
        format!("inner_proof_bytes: {inner}"),
        format!("block_proof_bytes: {} ({} with the statements)", proved.proof.len(), file.len()),
        format!("prove_ms: {ms}"),
    ])
}

fn serve(args: &[String]) {
    let mut keep = 1;
    let mut warm = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let value = || args.get(i + 1).and_then(|v| v.parse::<usize>().ok()).unwrap_or_else(|| die(format!("{} takes a number", args[i])));
        match args[i].as_str() {
            "--keep" => keep = value(),
            "--warm" => warm.push(value()),
            other => die(format!("unknown option {other}")),
        }
        i += 2;
    }
    let mut bp = BlockProver::new(keep);
    for n in warm {
        bp.warm(n, &mut |s| eprintln!("  {s}")).unwrap_or_else(|e| die(e));
        println!("warm: {n}");
    }
    println!("ready");
    let stdout = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap_or_else(|e| die(e));
        let words: Vec<String> = line.split_whitespace().map(String::from).collect();
        if words.is_empty() {
            continue;
        }
        let mut o = stdout.lock();
        if words.len() < 2 {
            let _ = writeln!(o, "failed {}: a line is <out request.json> <request.json>...", words[0]);
        } else {
            match aggregate(&mut bp, &words[0], &words[1..]) {
                Ok(lines) => {
                    for l in lines {
                        let _ = writeln!(o, "{l}");
                    }
                    let _ = writeln!(o, "done {}", words[0]);
                }
                Err(e) => {
                    let _ = writeln!(o, "failed {}: {e}", words[0]);
                }
            }
        }
        let _ = o.flush();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--serve") {
        return serve(&args[2..]);
    }
    if args.len() < 3 {
        die("usage: pq-block-aggregate <out request.json> <request.json>... | --serve [--keep K] [--warm N]...");
    }
    let lines = aggregate(&mut BlockProver::new(0), &args[1], &args[2..]).unwrap_or_else(|e| die(e));
    for l in lines {
        println!("{l}");
    }
}
