//! A block from mempool bundles: `bundles [bundles] [transfers per bundle]`.
//! Mempool nodes prove bundles of transfers (each a block-style proof, its chain from zero) and relay one bundle
//! proof instead of every transfer proof; the miner links the bundles into one block proof.
use std::time::Instant;

use pq_p3_block::{block_statement, bundles_statement, proof_bytes, prove_block, prove_block_from_bundles, verify, Leaf};
use pq_p3_transfer::sample;

fn main() {
    let arg = |i: usize, d: usize| std::env::args().nth(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (n_bundles, per_bundle) = (arg(1, 2), arg(2, 2));
    let shapes = [(1, 2), (2, 2), (1, 1), (2, 1)];
    let leaves: Vec<Leaf> = (0..n_bundles * per_bundle)
        .map(|i| {
            let (a, b) = shapes[i % shapes.len()];
            Leaf::prove(&sample::transfer(a, b, i as u64 + 1)).unwrap()
        })
        .collect();
    let tx_bytes: usize = leaves.iter().map(|l| postcard::to_allocvec(&l.proof).unwrap().len()).sum();

    let mut bundles = Vec::new();
    for (k, chunk) in leaves.chunks(per_bundle).enumerate() {
        let t = Instant::now();
        let b = prove_block(chunk, &mut |_| {}).unwrap();
        assert_eq!(b.statement, block_statement(chunk.iter().map(|l| &l.statement[..])));
        println!("bundle {k}: {} transfers, proof {} bytes, {:.1?}", chunk.len(), proof_bytes(&b), t.elapsed());
        bundles.push(b);
    }
    let bundle_bytes: usize = bundles.iter().map(proof_bytes).sum();

    let t = Instant::now();
    let block = prove_block_from_bundles(&bundles, &mut |l| println!("  {l}")).unwrap();
    let fold = t.elapsed();
    let expected = bundles_statement(bundles.iter().map(|b| &b.statement[..]));
    assert_eq!(block.statement, expected);
    let t = Instant::now();
    verify(&block, &expected).unwrap();
    let check = t.elapsed();
    let mut swapped: Vec<&[_]> = bundles.iter().map(|b| &b.statement[..]).collect();
    swapped.swap(0, 1);
    assert!(verify(&block, &bundles_statement(swapped)).is_err());
    println!(
        "block proof from {} bundles: {} bytes; miner's work {:.1?}; check {:.1?}",
        n_bundles,
        proof_bytes(&block),
        fold,
        check
    );
    println!(
        "relayed: {} bytes of bundle proofs instead of {} bytes of transfer proofs",
        bundle_bytes, tx_bytes
    );
    println!("refused for bundles in another order");
}
