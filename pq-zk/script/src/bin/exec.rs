//! pq-exec <witness.json>: runs the guest without proving; prints the cycle count and the public values.
use sp1_sdk::blocking::{Prover, ProverClient};
use sp1_sdk::SP1Stdin;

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
    if let Err(e) = pq_relation::relation(&input) {
        eprintln!("the relation does not hold natively: {e}");
        std::process::exit(1);
    }
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    let client = ProverClient::builder().cpu().build();
    let start = std::time::Instant::now();
    let (public, report) = client.execute(pq_zk_tools::ELF, stdin).run().expect("execution failed");
    println!("cycles: {}", report.total_instruction_count());
    println!("syscalls: {}", report.total_syscall_count());
    println!("execute_ms: {}", start.elapsed().as_millis());
    println!("public_values: {}", hex::encode(public.to_vec()));
}
