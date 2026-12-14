use pq_p3_transfer::{prover, public_values, sample, Shape, TransferAir};

fn constraints_hold(t: &pq_p3_transfer::Transfer) {
    let air = TransferAir::new(t.shape().unwrap(), None);
    p3_air::check_constraints(&air, &t.trace(air.rows()), &public_values(&t.public()).unwrap());
}

#[test]
fn honest_transfers_of_every_kind_of_shape() {
    for (i, o) in [(1, 1), (1, 2), (2, 2), (3, 5), (16, 16)] {
        constraints_hold(&sample::transfer(i, o, i as u64));
    }
}

#[test]
fn proof_round_trip_and_tampering() {
    let t = sample::transfer(2, 2, 3);
    let proof = prover::prove(&t).unwrap();
    assert_eq!(prover::verify(&proof).unwrap(), t.public());
    // a changed byte anywhere in the statement or the STARK: refused
    for at in [9, 9 + 40, 9 + 100, proof.len() / 2, proof.len() - 1] {
        let mut bad = proof.clone();
        bad[at] ^= 1;
        assert!(prover::verify(&bad).is_err(), "byte {at} changed: accepted");
    }
}

#[test]
#[should_panic]
fn more_out_than_in_refused() {
    let mut t = sample::transfer(1, 2, 1);
    t.outputs[0].amount += 1;
    constraints_hold(&t);
}

#[test]
#[should_panic]
fn less_out_than_in_refused() {
    let mut t = sample::transfer(1, 2, 1);
    t.fee -= 1;
    constraints_hold(&t);
}

#[test]
#[should_panic]
fn amounts_that_wrap_around_2_64_refused() {
    let mut t = sample::transfer(1, 2, 1);
    t.outputs[0].amount = u64::MAX;
    t.outputs[1].amount = t.inputs[0].amount - t.fee + 1;
    constraints_hold(&t);
}

#[test]
#[should_panic]
fn someone_elses_output_refused() {
    let mut t = sample::transfer(2, 1, 1);
    t.inputs[1].spend_key[0] ^= 1;
    constraints_hold(&t);
}

#[test]
#[should_panic]
fn same_output_twice_needs_the_same_key_image() {
    // spending one output twice in a transfer gives two equal key images: the node refuses those (not the proof)
    let mut t = sample::transfer(2, 1, 1);
    t.inputs[1] = t.inputs[0].clone();
    let p = t.public();
    assert_ne!(p.key_images[0], p.key_images[1]);
}

#[test]
fn shapes_out_of_range_refused() {
    assert!(Shape::new(0, 1).is_none() && Shape::new(17, 1).is_none() && Shape::new(1, 17).is_none());
}

#[test]
fn stored_schedule_keys_are_the_computed_ones() {
    let stored = include_bytes!("../src/schedule_keys.bin");
    assert!(prover::all_keys_bytes().unwrap() == stored, "run: cargo run --release --example schedule_keys");
}
