//! Sample transfers for the benchmark and the tests: inputs at the given leaves of a small tree, outputs that balance.

use pq_relation::transfer::{amount_commitment, apk, merkle_path, merkle_root, owner_commitment, pq_leaf};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::{Input, Output, Transfer};

pub fn transfer(inputs: usize, outputs: usize, seed: u64) -> Transfer {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut b32 = || -> [u8; 32] { core::array::from_fn(|_| rng.random()) };
    let n_leaves = 2 * inputs + 3;
    let mut leaves: Vec<[u8; 32]> = (0..n_leaves).map(|_| b32()).collect();
    let mut ins = Vec::new();
    for i in 0..inputs {
        let (k, g, rho, r) = (b32(), b32(), b32(), b32());
        let amount = 1_000_000_000_000 + i as u64 * 7_777;
        let index = 2 * i + 1;
        leaves[index] = pq_leaf(&owner_commitment(&apk(&k, &g), &rho), &amount_commitment(amount, &r));
        ins.push(Input { spend_key: k, image_key: g, rho, amount, randomness: r, leaf_index: index as u32, path: Vec::new() });
    }
    for i in ins.iter_mut() {
        i.path = merkle_path(&leaves, i.leaf_index as u64);
    }
    let total: u64 = ins.iter().map(|i| i.amount).sum();
    let fee = 10_000_000_000;
    let mut left = total - fee;
    let mut outs = Vec::new();
    for j in 0..outputs {
        let amount = if j + 1 == outputs { left } else { left / 3 };
        left -= amount;
        outs.push(Output { owner_commitment: owner_commitment(&apk(&b32(), &b32()), &b32()), amount, randomness: b32() });
    }
    Transfer { pq_root: merkle_root(&leaves), inputs: ins, outputs: outs, fee, notes_hash: b32() }
}
