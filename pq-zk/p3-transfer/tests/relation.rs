use p3_field::PrimeCharacteristicRing;
use pq_p3_transfer::*;

fn d(x: u32) -> Digest {
    core::array::from_fn(|i| F::from_u32(x * 100 + i as u32))
}

fn sample() -> Transfer {
    Transfer {
        spend_key: d(1),
        rho: d(2),
        amount: 5_000_000_000_000,
        randomness: d(3),
        leaf_index: 2_345_678,
        path: core::array::from_fn(|i| d(10 + i as u32)),
        outputs: [
            Output { owner_commitment: d(4), amount: 3_990_000_000_000, randomness: d(5) },
            Output { owner_commitment: d(6), amount: 1_000_000_000_000, randomness: d(7) },
        ],
        fee: 10_000_000_000,
        notes_hash: d(8),
    }
}

#[test]
fn honest_trace_satisfies_the_constraints() {
    let t = sample();
    let air = TransferAir::new(6);
    p3_air::check_constraints(&air, &t.trace(air.rows()), &t.public_values());
}

fn check(t: &Transfer) {
    let air = TransferAir::new(6);
    p3_air::check_constraints(&air, &t.trace(air.rows()), &t.public_values());
}

#[test]
#[should_panic]
fn more_out_than_in_refused() {
    let mut t = sample();
    t.outputs[0].amount += 1;
    check(&t);
}

#[test]
#[should_panic]
fn less_out_than_in_refused() {
    let mut t = sample();
    t.fee -= 1;
    check(&t);
}

#[test]
#[should_panic]
fn amounts_that_wrap_around_2_64_refused() {
    // 5 XMR = (2^64 - 1) + (5 XMR - fee + 1) - 2^64 + fee: equal modulo 2^64, not as integers
    let mut t = sample();
    t.outputs[0].amount = u64::MAX;
    t.outputs[1].amount = t.amount - t.fee + 1;
    check(&t);
}

#[test]
#[should_panic]
fn public_values_of_another_transfer_refused() {
    let t = sample();
    let mut other = sample();
    other.spend_key[0] += F::ONE;
    let air = TransferAir::new(6);
    p3_air::check_constraints(&air, &t.trace(air.rows()), &other.public_values());
}

#[test]
fn hash_matches_the_air() {
    // the trace's Poseidon2 rows give the same root and key image as the native hash
    let t = sample();
    let pv = t.public_values();
    let owner = owner_commitment(&apk(&t.spend_key), &t.rho);
    let l = leaf(&owner, &amount_commitment(t.amount, &t.randomness));
    assert_eq!(&pv[PV_ROOT..PV_ROOT + 8], &root_from_path(l, t.leaf_index, &t.path));
    assert_eq!(&pv[PV_KEY_IMAGE..PV_KEY_IMAGE + 8], &key_image(&t.spend_key, t.leaf_index));
    check(&t);
}
