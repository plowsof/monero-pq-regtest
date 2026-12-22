//! pq-block-aggregate [--max-per-proof K] [--max-blowup B] <out request.json> <request.json>...: block proofs for many
//! transfers. Each input is a request pq-wallet saved (`--save-request FILE --no-submit`) for pq_submit_transfer. The
//! transfers are split into as few block proofs of at most K transfers as that allows (default
//! [`block::MAX_PER_PROOF`], the most one proof holds), each at the largest blowup up to B (2, 4 or 8, default 8)
//! that fits. A smaller K or B needs less memory; a smaller B makes bigger proofs. Each block proof becomes a request
//! for pq_submit_aggregate whose proof is a block proof file (PQB1): the transfers' statements and one proof that
//! checks every transfer proof (a BLAKE2s recursion circuit, pq_p3_transfer::block), with the notes of each. One
//! proof is written to <out>; several to <out>.1, <out>.2, ...
//!
//! pq-block-aggregate --serve [--keep N] [--warm N]... [--max-per-proof K] [--max-blowup B]: a prover that stays
//! running and keeps the circuit and the prepared prover of the N most recently used proof sizes (default 1), so
//! later blocks of that size skip about half the work. It reads one block a line on stdin, `<out request.json>
//! <request.json>...` (paths without spaces), and answers each with the same lines as one run, then `done <out>` or
//! `failed <out>: <why>`. --warm N prepares proofs of N transfers before the first line.
use pq_p3_transfer::block::{self, BlockProver};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn die(why: impl std::fmt::Display) -> ! {
    eprintln!("pq-block-aggregate: {why}");
    std::process::exit(1)
}

/// Proves one block, as one or more block proofs, and writes their requests; the lines to print, or why it failed.
fn aggregate(bp: &mut BlockProver, max: usize, out: &str, inputs: &[String]) -> Result<Vec<String>, String> {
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
    let plan = block::plan(proofs.len(), max);
    let mut lines = vec![format!("block_proofs: {} ({})", plan.len(), plan.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(" + "))];
    let mut at = 0;
    for (i, &k) in plan.iter().enumerate() {
        let path = if plan.len() == 1 { out.to_string() } else { format!("{out}.{}", i + 1) };
        let chunk = &proofs[at..at + k];
        let inner: usize = chunk.iter().map(Vec::len).sum();
        let start = std::time::Instant::now();
        let proved = bp.prove(chunk, &mut |s| eprintln!("  {s}"))?;
        let ms = start.elapsed().as_millis();
        let file = block::block_file(proved.log_blowup, &proved.publics, &proved.proof);
        let request = json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_aggregate",
                             "params": {"proof": hex::encode(&file), "items": items[at..at + k]}});
        std::fs::write(&path, request.to_string()).map_err(|e| format!("{path}: {e}"))?;
        lines.push(format!("request: {path}"));
        lines.push(format!("aggregated: {k}"));
        lines.push(format!("inner_proof_bytes: {inner}"));
        lines.push(format!("block_proof_bytes: {} ({} with the statements)", proved.proof.len(), file.len()));
        lines.push(format!("blowup: {}", 1usize << proved.log_blowup));
        lines.push(format!("prove_ms: {ms}"));
        at += k;
    }
    Ok(lines)
}

/// Options shared by both modes: (max per proof, max log blowup, keep, warm, the rest).
fn options(args: &[String]) -> (usize, usize, usize, Vec<usize>, Vec<String>) {
    let (mut max, mut lb, mut keep, mut warm, mut rest) = (block::MAX_PER_PROOF, block::LOG_BLOWUP, 1, Vec::new(), Vec::new());
    let mut i = 0;
    while i < args.len() {
        let value = || args.get(i + 1).and_then(|v| v.parse::<usize>().ok()).unwrap_or_else(|| die(format!("{} takes a number", args[i])));
        match args[i].as_str() {
            "--max-per-proof" => max = value(),
            "--max-blowup" => {
                lb = match value() {
                    2 => 1,
                    4 => 2,
                    8 => 3,
                    b => die(format!("--max-blowup is 2, 4 or 8, not {b}")),
                }
            }
            "--keep" => keep = value(),
            "--warm" => warm.push(value()),
            _ => {
                rest.push(args[i].clone());
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    if max == 0 || max > block::MAX_PER_PROOF {
        die(format!("--max-per-proof is 1 to {}", block::MAX_PER_PROOF));
    }
    (max, lb, keep, warm, rest)
}

fn serve(args: &[String]) {
    let (max, lb, keep, warm, rest) = options(args);
    if let Some(other) = rest.first() {
        die(format!("unknown option {other}"));
    }
    let mut bp = BlockProver::new(keep).with_max_log_blowup(lb);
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
            match aggregate(&mut bp, max, &words[0], &words[1..]) {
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
    let (max, lb, _, _, rest) = options(&args[1..]);
    if rest.len() < 2 || rest[0].starts_with("--") {
        die("usage: pq-block-aggregate [--max-per-proof K] [--max-blowup B] <out request.json> <request.json>... | --serve [--keep N] [--warm N]... [--max-per-proof K] [--max-blowup B]");
    }
    let mut bp = BlockProver::new(1).with_max_log_blowup(lb);
    let lines = aggregate(&mut bp, max, &rest[0], &rest[1..]).unwrap_or_else(|e| die(e));
    for l in lines {
        println!("{l}");
    }
}
