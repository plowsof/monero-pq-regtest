//! A block proof is checked against [h_0, h_n, n], which the checker computes from the transfers' statements. Every
//! transfer is proved in one canonical shape, so the verifier depends only on the number of transfers: a checker
//! pins it once per number, from its own sample transfers.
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
    let real = leaves(&[(1, 2), (2, 2), (1, 1)], 100);
    let root = prove_block(&real, &mut |_| {}).unwrap();
    let expected = block_statement(real.iter().map(|l| &l.statement[..]));
    assert_eq!(root.statement, expected);
    assert_eq!(expected.len(), 2 * CHAIN + 1);

    // the pin for 3 transfers, made from other transfers of other shapes in another order: the same verifier
    let dir = std::env::temp_dir().join(format!("pq-block-pins-test-{}", std::process::id()));
    let pin = make_pin(&dir, 3).unwrap();
    assert_eq!(pinned_verifier(&dir, 3).unwrap(), pin);
    assert_eq!(root.verifier_bytes().unwrap(), pin, "the verifier depends on more than the number of transfers");
    let proof = root.proof_bytes().unwrap();
    check(&pin, &proof, &expected).expect("the block proof under the pin");

    let s: Vec<&[F]> = real.iter().map(|l| &l.statement[..]).collect();
    // a changed key image in the second transfer (the key images start at element 40)
    let mut changed: Vec<Vec<F>> = s.iter().map(|x| x.to_vec()).collect();
    changed[1][40] += F::new(1);
    assert!(check(&pin, &proof, &block_statement(changed.iter().map(|x| &x[..]))).is_err(), "a changed statement accepted");
    // another order, one left out, one twice in place of another, one extra
    assert!(check(&pin, &proof, &block_statement([s[1], s[0], s[2]])).is_err(), "another order accepted");
    assert!(check(&pin, &proof, &block_statement([s[0], s[1]])).is_err(), "a transfer left out accepted");
    assert!(check(&pin, &proof, &block_statement([s[0], s[1], s[1]])).is_err(), "a transfer twice accepted");
    assert!(check(&pin, &proof, &block_statement([s[0], s[1], s[2], s[2]])).is_err(), "an extra transfer accepted");
    // the right chain with a forged count
    let mut count = expected.clone();
    count[2 * CHAIN] += F::new(1);
    assert!(check(&pin, &proof, &count).is_err(), "a forged count accepted");

    // another number of transfers has another verifier, and no pin until one is made
    assert!(pinned_verifier(&dir, 2).is_err(), "a missing pin was made while checking");
    let two = make_pin(&dir, 2).unwrap();
    assert_ne!(two, pin);
    assert!(check(&two, &proof, &expected).is_err(), "accepted under another verifier");
    assert!(pinned_verifier(&dir, MAX_BLOCK_TRANSFERS + 1).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
