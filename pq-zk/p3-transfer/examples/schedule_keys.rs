//! Writes the verifier's key of every shape's schedule: src/schedule_keys.bin, or src/schedule_keys_d8.bin with
//! --features d8.
fn main() {
    let bytes = pq_p3_transfer::prover::all_keys_bytes().unwrap();
    let path = format!("{}/src/{}", env!("CARGO_MANIFEST_DIR"), pq_p3_transfer::prover::SCHEDULE_KEYS_FILE);
    std::fs::write(&path, &bytes).unwrap();
    println!("{} bytes to {path}", bytes.len());
}
