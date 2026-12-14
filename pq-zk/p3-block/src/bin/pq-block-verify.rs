//! pq-block-verify <block proof file> [--pins DIR]: checks a block proof (PQB1) against the verifier pinned for its
//! transfers' shapes (DIR, default <this binary>.pins/; made from sample transfers the first time a shape list is
//! seen), and prints for monerod, as pq-verify does for an aggregate, one line for each transfer and then
//! "OKA <n> <verify_ms>":
//!   "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)... <verify_ms>"
//! or "FAIL <reason>" and exit status 1.
use pq_p3_block::*;

fn fail(why: impl std::fmt::Display) -> ! {
    println!("FAIL {why}");
    std::process::exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let pins = match (args.len(), args.get(2).map(String::as_str)) {
        (2, _) => {
            let exe = std::env::current_exe().unwrap_or_else(|e| fail(e));
            std::path::PathBuf::from(format!("{}.pins", exe.display()))
        }
        (4, Some("--pins")) => std::path::PathBuf::from(&args[3]),
        _ => {
            eprintln!("usage: pq-block-verify <block proof file> [--pins DIR]");
            std::process::exit(2)
        }
    };
    let file = std::fs::read(&args[1]).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    let (publics, proof) = parse_block_file(&file).unwrap_or_else(|e| fail(e));
    let shapes: Vec<_> = publics
        .iter()
        .map(|p| pq_p3_transfer::Shape { inputs: p.key_images.len(), outputs: p.outputs.len() })
        .collect();
    let statements: Vec<Vec<pq_p3_transfer::F>> = publics
        .iter()
        .map(|p| pq_p3_transfer::public_values(p).unwrap_or_else(|| fail("a statement of an unknown shape")))
        .collect();
    let pin = pinned_verifier(&pins, &shapes).unwrap_or_else(|e| fail(e));
    let start = std::time::Instant::now();
    check(&pin, proof, &block_statement(statements.iter().map(|s| &s[..]))).unwrap_or_else(|e| fail(e));
    let ms = start.elapsed().as_millis();
    for t in &publics {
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
    println!("OKA {} {ms}", publics.len());
}
