//! Writes src/schedule_keys.bin: the verifier's key of every shape's schedule.
fn main() {
    let bytes = pq_p3_transfer::prover::all_keys_bytes().unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/src/schedule_keys.bin"), &bytes).unwrap();
    println!("{} bytes", bytes.len());
}
