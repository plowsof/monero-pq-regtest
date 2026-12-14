//! A block proof is checked against [h_0, h_n, n], which the checker computes from the transfers' statements; its
//! verifier depends only on the transfers' shapes, so a checker can pin it from its own sample transfers.
use pq_p3_block::*;
use pq_p3_transfer::{sample, F};

fn leaves(shapes: &[(usize, usize)], seed: u64) -> Vec<Leaf> {
    shapes
        .iter()
        .enumerate()
        .map(|(i, &(a, b))| Leaf::prove(&sample::transfer(a, b, seed + i as u64)).unwrap())
        .collect()
}

#[test]
fn checked_against_the_chain_of_the_transfers() {
    let shapes = [(1, 2), (2, 2), (1, 1)];
    let real = leaves(&shapes, 100);
    let root = prove_block(&real, &mut |_| {}).unwrap();
    let expected = block_statement(real.iter().map(|l| &l.statement[..]));
    assert_eq!(root.statement, expected);
    assert_eq!(expected.len(), 2 * CHAIN + 1);

    let pin = prove_block(&leaves(&shapes, 200), &mut |_| {}).unwrap().verifier_bytes().unwrap();
    assert_eq!(root.verifier_bytes().unwrap(), pin, "the verifier depends on more than the shapes");
    let proof = root.proof_bytes().unwrap();
    check(&pin, &proof, &expected).expect("the block proof under the pin");

    // a changed key image in the second transfer, the transfers in another order, one transfer left out
    let mut changed: Vec<Vec<F>> = real.iter().map(|l| l.statement.clone()).collect();
    changed[1][28] += F::new(1);
    let wrong = block_statement(changed.iter().map(|s| &s[..]));
    assert!(check(&pin, &proof, &wrong).is_err(), "a changed statement accepted");
    let swapped = block_statement([&real[1].statement[..], &real[0].statement, &real[2].statement]);
    assert!(check(&pin, &proof, &swapped).is_err(), "another order accepted");
    let fewer = block_statement([&real[0].statement[..], &real[1].statement]);
    assert!(check(&pin, &proof, &fewer).is_err(), "a transfer left out accepted");

    let other = prove_block(&leaves(&[(2, 2), (1, 2), (1, 1)], 300), &mut |_| {}).unwrap().verifier_bytes().unwrap();
    assert_ne!(other, pin, "shapes in another order give the same verifier");
    assert!(check(&other, &proof, &expected).is_err(), "accepted under another verifier");
}
