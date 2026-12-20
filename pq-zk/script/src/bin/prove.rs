//! pq-prove <witness.json> <proof file> [dedicated|core|compressed]: makes the STARK proof of one migration from the
//! witness JSON of pq_build_witness. dedicated, the default, is our BLAKE2s STARK; core and compressed are SP1.
//! Prints cycles, prove time, proof size and verify time, as key: value lines.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        eprintln!("usage: pq-prove <witness.json> <proof file> [dedicated|core|compressed]");
        std::process::exit(2);
    }
    let mode = args.get(3).map(String::as_str).unwrap_or("dedicated");
    let input = pq_zk_tools::read_input(&args[1]).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    let (bytes, public, stats) = pq_zk_tools::prove(&pq_relation::GuestInput::Migration(input), mode).unwrap_or_else(|e| {
        eprintln!("no proof made: {e}");
        std::process::exit(1)
    });
    std::fs::write(&args[2], &bytes).expect("writing the proof failed");
    stats.print(mode);
    println!("public_values: {}", hex::encode(public.to_bytes()));
}
