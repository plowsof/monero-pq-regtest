//! The dependency-free Poseidon2 of pq-relation (used by the SP1 guest and the wallet) against Plonky3's.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_24, KoalaBear};
use p3_symmetric::Permutation;
use pq_relation::poseidon2 as plain;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

#[test]
fn same_permutation_as_plonky3() {
    let perm = default_koalabear_poseidon2_24();
    let mut rng = StdRng::seed_from_u64(1);
    for case in 0..200 {
        let input: [u32; 24] = core::array::from_fn(|i| match case {
            0 => 0,
            1 => i as u32,
            2 => plain::WIDTH as u32 + 0x7f00_0000 - 24, // the largest values below p
            _ => rng.random_range(0..0x7f00_0001),
        });
        let mut a = input;
        plain::permute(&mut a);
        let mut b: [KoalaBear; 24] = input.map(KoalaBear::from_u32);
        perm.permute_mut(&mut b);
        assert_eq!(a, b.map(|x| x.as_canonical_u32()), "input {input:?}");
    }
}

#[test]
fn same_hashes_as_the_air() {
    // pq-p3-transfer's hashes (what the proof computes) against pq-relation's (what the wallet and guest compute)
    use pq_p3_transfer as air;
    let mut rng = StdRng::seed_from_u64(2);
    for _ in 0..20 {
        let a: [u32; 8] = core::array::from_fn(|_| rng.random_range(0..0x7f00_0001));
        let b: [u32; 8] = core::array::from_fn(|_| rng.random_range(0..0x7f00_0001));
        let fa = a.map(KoalaBear::from_u32);
        let fb = b.map(KoalaBear::from_u32);
        let amount: u64 = rng.random();
        let index: u32 = rng.random();
        let canon = |d: [KoalaBear; 8]| d.map(|x| x.as_canonical_u32());
        assert_eq!(plain::node(&a, &b), canon(air::node(&fa, &fb)));
        assert_eq!(plain::leaf(&a, &b), canon(air::leaf(&fa, &fb)));
        assert_eq!(plain::owner_commitment(&a, &b), canon(air::owner_commitment(&fa, &fb)));
        assert_eq!(plain::apk(&a), canon(air::apk(&fa)));
        assert_eq!(plain::amount_commitment(amount, &a), canon(air::amount_commitment(amount, &fa)));
        assert_eq!(plain::key_image(&a, index), canon(air::key_image(&fa, index)));
    }
    let _ = KoalaBear::ZERO;
}

/// Test vectors for the daemon's C++ copy (src/pq_migration/poseidon2.h): printed with --nocapture.
#[test]
fn print_vectors_for_cpp() {
    let input: [u32; 24] = core::array::from_fn(|i| (i as u32) * 0x0101_0101 % 0x7f00_0001);
    let mut a = input;
    plain::permute(&mut a);
    println!("permute(i * 0x01010101 mod p) = {a:08x?}");
    let z = plain::zero_hashes(32);
    println!("zero_hashes[32] = {:08x?}", z[32]);
    println!("leaf([1;8],[2;8]) = {:08x?}", plain::leaf(&[1; 8], &[2; 8]));
    println!("amount_commitment(5e12, [3;8]) = {:08x?}", plain::amount_commitment(5_000_000_000_000, &[3; 8]));
}
