//! Writes a sample transfer proof (2 in -> 2 out) to the file given, for pq-verify.
fn main() {
    let path = std::env::args().nth(1).expect("usage: write_proof <file>");
    let t = pq_p3_transfer::sample::transfer(2, 2, 9);
    std::fs::write(path, pq_p3_transfer::prover::prove(&t).unwrap()).unwrap();
}
