//! pq-exec <witness.json>: runs the guest on a migration witness without proving; prints the cycle count.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: pq-exec <witness.json>");
        std::process::exit(2);
    }
    let input = pq_zk_tools::read_input(&args[1]).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    let start = std::time::Instant::now();
    let (public, cycles, syscalls) = pq_zk_tools::execute(&pq_relation::GuestInput::Migration(input)).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    println!("cycles: {cycles}");
    println!("syscalls: {syscalls}");
    println!("execute_ms: {}", start.elapsed().as_millis());
    println!("public_values: {}", hex::encode(public.to_bytes()));
}
