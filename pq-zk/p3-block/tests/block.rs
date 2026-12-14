//! A block proof's verifier depends only on the transfers' shapes, so a checker can pin it from its own sample
//! transfers; the proof is refused for any other statement or verifier.
use pq_p3_block::*;
use pq_p3_transfer::sample;

fn block(shapes: &[(usize, usize)], seed: u64) -> Node {
    let leaves: Vec<Leaf> = shapes
        .iter()
        .enumerate()
        .map(|(i, &(a, b))| Leaf::prove(&sample::transfer(a, b, seed + i as u64)).unwrap())
        .collect();
    prove_block(&leaves, &mut |_| {}).unwrap()
}

#[test]
fn pinned_from_other_transfers_of_the_same_shapes() {
    let real = block(&[(1, 2), (2, 2)], 100);
    let pin = block(&[(1, 2), (2, 2)], 200).verifier_bytes().unwrap();
    assert_eq!(real.verifier_bytes().unwrap(), pin, "the verifier depends on more than the shapes");
    let proof = real.proof_bytes().unwrap();
    check(&pin, &proof, &real.statement).expect("the block proof under the pin");

    let mut wrong = real.statement.clone();
    wrong[30] = wrong[30] + pq_p3_transfer::F::new(1);
    assert!(check(&pin, &proof, &wrong).is_err(), "a changed key image accepted");
    assert!(check(&pin, &proof, &real.statement[..real.statement.len() - 1]).is_err(), "a short statement accepted");

    let other = block(&[(2, 2), (1, 2)], 300).verifier_bytes().unwrap();
    assert_ne!(other, pin, "shapes in another order give the same verifier");
    assert!(check(&other, &proof, &real.statement).is_err(), "accepted under another verifier");
}
