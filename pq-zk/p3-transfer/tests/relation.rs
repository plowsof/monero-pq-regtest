use p3_field::PrimeCharacteristicRing;
use pq_p3_transfer::{prover, public_values, sample, Shape, TransferAir};

fn constraints_hold(t: &pq_p3_transfer::Transfer) {
    let air = TransferAir::new(t.shape().unwrap(), None);
    p3_air::check_constraints(&air, &t.trace(air.rows()), &public_values(&t.public()).unwrap());
}

#[test]
fn honest_transfers_of_every_kind_of_shape() {
    for (i, o) in [(1, 1), (1, 2), (2, 2), (3, 5), (4, 16)] {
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
fn another_image_key_refused() {
    // a wrong kgi would give fresh key images for an output already spent: the owner commitment refuses it
    let mut t = sample::transfer(2, 1, 1);
    t.inputs[1].image_key[0] ^= 1;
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
    assert!(Shape::new(0, 1).is_none() && Shape::new(5, 1).is_none() && Shape::new(1, 17).is_none());
}

#[test]
fn stored_schedule_keys_are_the_computed_ones() {
    let stored = prover::SCHEDULE_KEYS;
    assert!(prover::all_keys_bytes().unwrap() == stored, "run: cargo run --release --example schedule_keys (with the same features)");
}

// public values of the canonical shape: key images from 40 (4 x 12), outputs from 88 (16 x 24), enable bits from 472
const D: usize = pq_relation::poseidon2::DIGEST;
const PV_KI: usize = 40;
const PV_OUT: usize = PV_KI + 4 * D;
const PV_EN_IN: usize = PV_OUT + 16 * 2 * D;
const PV_EN_OUT: usize = PV_EN_IN + 4;

fn constraints_hold_with(t: &pq_p3_transfer::Transfer, pv: &[pq_p3_transfer::F]) {
    let air = TransferAir::new(t.shape().unwrap(), None);
    p3_air::check_constraints(&air, &t.trace(air.rows()), pv);
}

#[test]
fn every_transfer_has_the_same_verifier() {
    let a = TransferAir::new(Shape::new(1, 1).unwrap(), None);
    let b = TransferAir::new(Shape::new(4, 16).unwrap(), None);
    assert_eq!((a.shape, a.log_rows), (b.shape, b.log_rows));
    assert_eq!(public_values(&sample::transfer(1, 1, 1).public()).unwrap().len(), PV_EN_OUT + 16);
}

#[test]
#[should_panic]
fn a_disabled_output_cannot_carry_an_amount() {
    // the trace pays a third output, taken from the first; the statement says the third slot is disabled
    let t = sample::transfer(1, 2, 1);
    let pv = public_values(&t.public()).unwrap();
    let mut hidden = t.clone();
    let mut extra = hidden.outputs[0].clone();
    extra.amount = 5;
    hidden.outputs[0].amount -= 5;
    hidden.outputs.push(extra);
    // the statement's commitment of output 0 must match the trace: use the hidden transfer's, keep slot 2 disabled
    let mut pv2 = public_values(&hidden.public()).unwrap();
    for x in 0..2 * D {
        pv2[PV_OUT + 2 * 2 * D + x] = pq_p3_transfer::F::default();
    }
    pv2[PV_EN_OUT + 2] = pv[PV_EN_OUT + 2];
    constraints_hold_with(&hidden, &pv2);
}

#[test]
#[should_panic]
fn a_disabled_input_cannot_carry_an_amount() {
    // a second input slot left disabled, but its amount counted in the balance
    let t = sample::transfer(2, 2, 1);
    let mut pv = public_values(&t.public()).unwrap();
    pv[PV_EN_IN + 1] = pq_p3_transfer::F::default();
    for x in 0..D {
        pv[PV_KI + D + x] = pq_p3_transfer::F::default();
    }
    constraints_hold_with(&t, &pv);
}

#[test]
#[should_panic]
fn a_disabled_slot_has_no_key_image() {
    let t = sample::transfer(1, 2, 1);
    let mut pv = public_values(&t.public()).unwrap();
    pv[PV_KI + D] = pq_p3_transfer::F::from_u32(7);
    constraints_hold_with(&t, &pv);
}

#[test]
#[should_panic]
fn enabled_slots_come_first() {
    let t = sample::transfer(1, 2, 1);
    let mut pv = public_values(&t.public()).unwrap();
    pv[PV_EN_OUT + 5] = pq_p3_transfer::F::from_u32(1);
    constraints_hold_with(&t, &pv);
}
