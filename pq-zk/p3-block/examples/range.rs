//! One proof for a row of blocks: `range [blocks] [transfers per block]`.
//! Each block's chain starts where the previous block's ended, so the block proofs fold into one proof for the whole
//! range, and the block proofs can then be dropped from the chain.
use std::time::Instant;

use pq_p3_block::{block_statement, chain_end, proof_bytes, prove_block_from, prove_range, verify, Leaf};
use pq_p3_transfer::sample;

fn main() {
    let arg = |i: usize, d: usize| std::env::args().nth(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (blocks, per_block) = (arg(1, 2), arg(2, 2));
    let shapes = [(1, 2), (2, 2), (1, 1), (2, 1)];
    let t = Instant::now();
    let leaves: Vec<Leaf> = (0..blocks * per_block)
        .map(|i| {
            let (a, b) = shapes[i % shapes.len()];
            Leaf::prove(&sample::transfer(a, b, i as u64 + 1)).unwrap()
        })
        .collect();
    println!("{} transfer proofs: {:.1?}", leaves.len(), t.elapsed());

    let mut start = [Default::default(); 8];
    let mut block_proofs = Vec::new();
    let mut block_bytes = 0;
    for (k, chunk) in leaves.chunks(per_block).enumerate() {
        let t = Instant::now();
        let node = prove_block_from(start, chunk, &mut |_| {}).unwrap();
        block_bytes += proof_bytes(&node);
        println!("block {k}: {} transfers, proof {} bytes, {:.1?}", chunk.len(), proof_bytes(&node), t.elapsed());
        start = chain_end(&node.statement);
        block_proofs.push(node);
    }

    // a range cannot be made from blocks out of order
    let mut swapped: Vec<_> = Vec::new();
    for (k, chunk) in leaves.chunks(per_block).enumerate().take(2) {
        let s = if k == 0 { chain_end(&block_proofs[0].statement) } else { [Default::default(); 8] };
        swapped.push(prove_block_from(s, chunk, &mut |_| {}).unwrap());
    }
    if blocks >= 2 {
        assert!(prove_range(swapped, &mut |_| {}).is_err(), "unchained blocks folded");
        println!("refused: blocks not chained in order");
    }

    let t = Instant::now();
    let range = prove_range(block_proofs, &mut |l| println!("  {l}")).unwrap();
    let fold = t.elapsed();
    let expected = block_statement(leaves.iter().map(|l| &l.statement[..]));
    assert_eq!(range.statement, expected, "range statement is not the chain of all its transfers");
    let t = Instant::now();
    verify(&range, &expected).unwrap();
    let check = t.elapsed();
    let mut wrong = expected.clone();
    wrong[9] = wrong[9] + p3_koala_bear::KoalaBear::new(1);
    assert!(verify(&range, &wrong).is_err());
    println!(
        "range proof: {} bytes for {} blocks ({} transfers), replacing {} bytes of block proofs; folding {:.1?}; check {:.1?}",
        proof_bytes(&range),
        blocks,
        leaves.len(),
        block_bytes,
        fold,
        check
    );
    println!("refused for a changed statement");
}
