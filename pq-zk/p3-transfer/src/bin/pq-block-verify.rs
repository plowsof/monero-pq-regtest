//! pq-block-verify <block proof file> [--pins DIR]: checks a block proof (PQB1) against the pin for its number of
//! transfers and its blowup (DIR, default <this binary>.pins/), and prints for monerod, as pq-verify does for an aggregate, one line
//! for each transfer and then "OKA <n> <verify_ms>":
//!   "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)... <verify_ms>"
//! or "FAIL <reason>" and exit status 1. Without the pin the proof cannot be checked, which says nothing about it:
//! "CANNOT <reason>", exit status 1. Pins are made ahead of time with
//! pq-block-verify --make-pin <n> [--blowup B] [--pins DIR] (B is 2, 4 or 8, default 8, or the largest below it
//! that fits), never while checking a block.
use pq_p3_transfer::block;

fn fail(why: impl std::fmt::Display) -> ! {
    println!("FAIL {why}");
    std::process::exit(1)
}

fn cannot(why: impl std::fmt::Display) -> ! {
    println!("CANNOT {why}");
    std::process::exit(1)
}

fn default_pins() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|e| fail(e));
    std::path::PathBuf::from(format!("{}.pins", exe.display()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--make-pin") {
        let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or_else(|| fail("--make-pin <n>"));
        let (mut pins, mut lb) = (default_pins(), block::LOG_BLOWUP);
        let mut i = 3;
        while i < args.len() {
            let v = args.get(i + 1).unwrap_or_else(|| fail(format!("{} takes a value", args[i])));
            match args[i].as_str() {
                "--pins" => pins = std::path::PathBuf::from(v),
                "--blowup" => {
                    lb = match v.as_str() {
                        "2" => 1,
                        "4" => 2,
                        "8" => 3,
                        _ => fail("--blowup is 2, 4 or 8"),
                    }
                }
                other => fail(format!("unknown option {other}")),
            }
            i += 2;
        }
        let start = std::time::Instant::now();
        let pin = block::store_pin(&pins, n, lb).unwrap_or_else(|e| fail(e));
        println!(
            "OK pin for {n} transfers at blowup {} in {} ({} bytes, {} ms)",
            1usize << pin[0],
            pins.display(),
            pin.len(),
            start.elapsed().as_millis()
        );
        return;
    }
    let pins = match (args.len(), args.get(2).map(String::as_str)) {
        (2, _) => default_pins(),
        (4, Some("--pins")) => std::path::PathBuf::from(&args[3]),
        _ => {
            eprintln!("usage: pq-block-verify <block proof file> [--pins DIR] | --make-pin <n> [--blowup B] [--pins DIR]");
            std::process::exit(2)
        }
    };
    let len = std::fs::metadata(&args[1]).map(|m| m.len()).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    if len > block::MAX_BLOCK_FILE as u64 {
        fail("block proof file too large");
    }
    let file = std::fs::read(&args[1]).unwrap_or_else(|e| fail(format!("cannot read the proof: {e}")));
    let (log_blowup, publics, proof) = block::parse_block_file(&file).unwrap_or_else(|e| fail(e));
    let values: Vec<Vec<pq_p3_transfer::F>> = publics
        .iter()
        .map(|p| pq_p3_transfer::public_values(p).unwrap_or_else(|| fail("a statement of an unknown shape")))
        .collect();
    let pin = block::pinned(&pins, publics.len(), log_blowup).unwrap_or_else(|e| cannot(e));
    let start = std::time::Instant::now();
    let statement = block::statement(values.iter().map(|v| &v[..])).unwrap_or_else(|e| fail(e));
    block::check(&pin, proof, &statement).unwrap_or_else(|e| fail(e));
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
