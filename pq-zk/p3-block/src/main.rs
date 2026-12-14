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
    let expected = block_statement(leaves.iter().map(|l| &l.statement[..]));
    assert_eq!(root.statement, expected);
    verify(&root, &expected).unwrap();
    println!("block proof: {} bytes for {n} transfers; folding {prove:.1?}; check {:.1?}", proof_bytes(&root), t.elapsed());
    let sz = |v: Result<Vec<u8>, postcard::Error>| v.map(|v| v.len()).unwrap_or(0);
    let p = &root.proof;
    println!(
        "  parts: stark {} | non-primitive tables {} ({} entries, {} public values) | rest (common data, sizes) {} | artifact {}",
        sz(postcard::to_allocvec(&p.proof)),
        sz(postcard::to_allocvec(&p.non_primitives)),
        p.non_primitives.len(),
        p.non_primitives.iter().map(|e| e.public_values.len()).sum::<usize>(),
        sz(postcard::to_allocvec(p)) - sz(postcard::to_allocvec(&p.proof)) - sz(postcard::to_allocvec(&p.non_primitives)),
        root.proof_bytes().map(|v| v.len()).unwrap_or(0),
    );
    for (i, inst) in p.proof.opened_values.instances.iter().enumerate() {
        println!(
            "  table {i}: 2^{} rows, width {}, permutation {}",
            p.proof.degree_bits.get(i).copied().unwrap_or(0),
            inst.base_opened_values.trace_local.len(),
            inst.permutation_local.len()
        );
    }
    let mut wrong = root.statement.clone();
    wrong[CHAIN] += pq_p3_transfer::F::new(1);
    assert!(verify(&root, &wrong).is_err());
    println!("refused for a changed statement");

    // the same block built while its transfers arrive: what is left once the last one is in
    if std::env::var("STREAM").is_ok() {
        let mut acc = Accumulator::new();
        let t = std::time::Instant::now();
        for l in &leaves[..n - 1] {
            acc.push(l).unwrap();
        }
        let before = t.elapsed();
        let t = std::time::Instant::now();
        acc.push(&leaves[n - 1]).unwrap();
        let streamed = acc.finish().unwrap();
        let tail = t.elapsed();
        verify(&streamed, &expected).unwrap();
        println!(
            "while arriving: {before:.1?} of folding before the last transfer, {tail:.1?} after it; {} bytes",
            proof_bytes(&streamed)
        );
    }
}
