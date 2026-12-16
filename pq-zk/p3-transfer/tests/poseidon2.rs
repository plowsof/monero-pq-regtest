//! The dependency-free Poseidon2 of pq-relation (used by the SP1 guest and the wallet) against Plonky3's.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_32, KoalaBear};
use p3_symmetric::Permutation;
use pq_relation::poseidon2 as plain;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

#[test]
fn same_permutation_as_plonky3() {
    let perm = default_koalabear_poseidon2_32();
    let mut rng = StdRng::seed_from_u64(1);
    for case in 0..200 {
        let input: [u32; 32] = core::array::from_fn(|i| match case {
            0 => 0,
            1 => i as u32,
            2 => plain::WIDTH as u32 + 0x7f00_0000 - 32, // the largest values below p
            _ => rng.random_range(0..0x7f00_0001),
        });
        let mut a = input;
        plain::permute(&mut a);
        let mut b: [KoalaBear; 32] = input.map(KoalaBear::from_u32);
        perm.permute_mut(&mut b);
        assert_eq!(a, b.map(|x| x.as_canonical_u32()), "input {input:?}");
    }
}

/// Test vectors for the daemon's C++ copy (src/pq_migration/poseidon2.h): printed with --nocapture.
#[test]
fn print_vectors_for_cpp() {
    let input: [u32; 32] = core::array::from_fn(|i| (i as u32) * 0x0101_0101 % 0x7f00_0001);
    let mut a = input;
    plain::permute(&mut a);
    println!("permute(i * 0x01010101 mod p) = {a:08x?}");
    let z = plain::zero_hashes(32);
    println!("zero_hashes[32] = {:08x?}", z[32]);
    println!("leaf([1;12],[2;12]) = {:08x?}", plain::leaf(&[1; 12], &[2; 12]));
    println!("amount_commitment(5e12, [3;12]) = {:08x?}", plain::amount_commitment(5_000_000_000_000, &[3; 12]));
}
