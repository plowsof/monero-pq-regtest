//! write_block <out> [n]: a block proof file (PQB1) for n sample transfers, to try pq-verify / pq-block-verify on.
use pq_p3_block::*;
use pq_p3_transfer::{prover, sample};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2);
    let shapes = [(1, 2), (2, 2)];
    let mut publics = Vec::new();
    let mut leaves = Vec::new();
    for i in 0..n {
        let (a, b) = shapes[i % 2];
        let bytes = prover::prove(&sample::transfer(a, b, 50 + i as u64)).unwrap();
        publics.push(prover::verify(&bytes).unwrap());
        leaves.push(Leaf::from_bytes(&bytes).unwrap());
    }
    let root = prove_block(&leaves, &mut |s| eprintln!("  {s}")).unwrap();
    std::fs::write(&args[1], block_file(&publics, &root.proof_bytes().unwrap())).unwrap();
}
