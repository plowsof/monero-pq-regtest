//! Fold N sample transfers into one proof and report size and time: pq-p3-block [N]
use pq_p3_transfer::sample;
use pq_p3_block::*;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(4);
    let shapes = [(1, 2), (2, 2), (1, 1), (2, 1)];
    let t = std::time::Instant::now();
    let leaves: Vec<Leaf> = (0..n)
        .map(|i| {
            let (a, b) = shapes[i % shapes.len()];
            Leaf::prove(&sample::transfer(a, b, i as u64 + 1)).unwrap()
        })
        .collect();
    let leaf_bytes: usize = leaves.iter().map(|l| postcard::to_allocvec(&l.proof).unwrap().len()).sum();
    println!("{n} transfer proofs, {leaf_bytes} bytes: {:.1?}", t.elapsed());
    let t = std::time::Instant::now();
    let root = prove_block(&leaves, &mut |s| println!("  {s}")).unwrap();
    let prove = t.elapsed();
    let t = std::time::Instant::now();
    verify(&root, &root.statement).unwrap();
    println!("block proof: {} bytes for {n} transfers; folding {prove:.1?}; check {:.1?}", proof_bytes(&root), t.elapsed());
    let mut wrong = root.statement.clone();
    let last = wrong.len() - 1;
    wrong[last] = wrong[last] + pq_p3_transfer::F::new(1);
    assert!(verify(&root, &wrong).is_err());
    println!("refused for a changed statement");
}
