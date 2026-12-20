//! The leaf hash: Keccak-256 of "pq_leaf" || content, 224 bytes, two blocks, one row a leaf. The second block is
//! absorbed into the first permutation's output byte by byte through the XOR table. Takes (content, digest) on the
//! "leaf" bus.

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bytes::{self, ByteCounts, XorCounts};
use crate::keccak::{self, lanes, permute, state_bytes, RATE, STATE_LIMBS};

pub const BUS: &str = "leaf";
pub const PREFIX: &[u8; 7] = b"pq_leaf";
/// Bytes after the prefix.
pub const CONTENT: usize = 217;
const FIRST: usize = RATE - PREFIX.len();
const SECOND: usize = CONTENT - FIRST;

const BODY: usize = 0;
const OUT1: usize = BODY + CONTENT;
const OUT1_BYTES: usize = OUT1 + STATE_LIMBS;
const XORED: usize = OUT1_BYTES + RATE;
const OUT2: usize = XORED + RATE;
const DIGEST: usize = OUT2 + STATE_LIMBS;
const ACTIVE: usize = DIGEST + 32;
pub const WIDTH: usize = ACTIVE + 1;

fn second_block() -> [i64; RATE] {
    // the second block's bytes after the content: the padding
    let mut b = [0i64; RATE];
    b[SECOND] = 0x01;
    b[RATE - 1] ^= 0x80;
    b
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LeafHash;

impl<F> BaseAir<F> for LeafHash {
    fn width(&self) -> usize {
        WIDTH
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for LeafHash {
    fn eval(&self, builder: &mut AB) {
        let row: Vec<AB::Var> = builder.main().current_slice().to_vec();
        let x = |i: usize| -> AB::Expr { row[i].into() };
        let e = |r: core::ops::Range<usize>| -> Vec<AB::Expr> { row[r].iter().map(|&v| v.into()).collect() };
        let active = x(ACTIVE);
        builder.assert_bool(active.clone());
        let k256 = AB::Expr::from_u32(256);

        let mut sent = e(BODY..OUT1);
        sent.extend(e(OUT1_BYTES..XORED));
        sent.extend(e(DIGEST..ACTIVE));
        bytes::send(builder, &sent);

        // first permutation: the prefix and the first 129 content bytes, capacity zero
        let mut b1: Vec<AB::Expr> = PREFIX.iter().map(|&b| AB::Expr::from_u8(b)).collect();
        b1.extend(e(BODY..BODY + FIRST));
        let mut msg: Vec<AB::Expr> = (0..RATE / 2).map(|k| b1[2 * k].clone() + b1[2 * k + 1].clone() * k256.clone()).collect();
        msg.resize(STATE_LIMBS, AB::Expr::ZERO);
        msg.extend(e(OUT1..OUT1_BYTES));
        builder.push_interaction(keccak::PERM_BUS, msg, Count::bounded(-active.clone(), 1));

        // the rate of its output as bytes, XORed with the second block
        for k in 0..RATE / 2 {
            builder.assert_eq(row[OUT1 + k], x(OUT1_BYTES + 2 * k) + x(OUT1_BYTES + 2 * k + 1) * k256.clone());
        }
        let pad = second_block();
        for i in 0..RATE {
            let b2 = if i < SECOND { x(BODY + FIRST + i) } else { AB::Expr::from_i64(pad[i]) };
            builder.push_interaction(bytes::XOR_BUS, [x(OUT1_BYTES + i), b2, x(XORED + i)], 1);
        }

        // second permutation
        let mut msg: Vec<AB::Expr> = (0..RATE / 2).map(|k| x(XORED + 2 * k) + x(XORED + 2 * k + 1) * k256.clone()).collect();
        msg.extend(e(OUT1 + RATE / 2..OUT1_BYTES));
        msg.extend(e(OUT2..DIGEST));
        builder.push_interaction(keccak::PERM_BUS, msg, Count::bounded(-active.clone(), 1));
        for k in 0..16 {
            builder.assert_eq(row[OUT2 + k], x(DIGEST + 2 * k) + x(DIGEST + 2 * k + 1) * k256.clone());
        }

        let mut leaf = e(BODY..OUT1);
        leaf.extend(e(DIGEST..ACTIVE));
        builder.push_interaction(BUS, leaf, Count::bounded(active, 1));
    }
}

/// Keccak-256 of the prefix and `content`, and the two permutation inputs it takes.
pub fn hash(content: &[u8; CONTENT]) -> ([u8; 32], [[u64; 25]; 2]) {
    let mut st = [0u8; 200];
    st[..PREFIX.len()].copy_from_slice(PREFIX);
    st[PREFIX.len()..RATE].copy_from_slice(&content[..FIRST]);
    let in1 = lanes(&st);
    let mut s2 = state_bytes(&permute(&in1));
    let pad = second_block();
    for i in 0..RATE {
        s2[i] ^= if i < SECOND { content[FIRST + i] } else { pad[i] as u8 };
    }
    let in2 = lanes(&s2);
    let out = state_bytes(&permute(&in2));
    (out[..32].try_into().unwrap(), [in1, in2])
}

/// The trace for `leaves` (at least `min_rows` rows), and the permutation inputs it asks for.
pub fn trace<F: Field>(leaves: &[[u8; CONTENT]], min_rows: usize, counts: &mut ByteCounts, xors: &mut XorCounts) -> (RowMajorMatrix<F>, Vec<[u64; 25]>) {
    let rows = leaves.len().max(min_rows).next_power_of_two();
    let mut v = F::zero_vec(rows * WIDTH);
    let mut inputs = vec![];
    for (r, row) in v.chunks_mut(WIDTH).enumerate() {
        let (content, active) = match leaves.get(r) {
            Some(c) => (*c, true),
            None => ([0u8; CONTENT], false),
        };
        let (digest, [in1, in2]) = hash(&content);
        let out1 = state_bytes(&permute(&in1));
        let x2 = state_bytes(&in2);
        let out2 = state_bytes(&permute(&in2));
        let set = |row: &mut [F], at: usize, v: &[u8]| v.iter().enumerate().for_each(|(i, &b)| row[at + i] = F::from_u8(b));
        set(row, BODY, &content);
        for k in 0..STATE_LIMBS {
            row[OUT1 + k] = F::from_u32(out1[2 * k] as u32 | (out1[2 * k + 1] as u32) << 8);
            row[OUT2 + k] = F::from_u32(out2[2 * k] as u32 | (out2[2 * k + 1] as u32) << 8);
        }
        set(row, OUT1_BYTES, &out1[..RATE]);
        set(row, XORED, &x2[..RATE]);
        set(row, DIGEST, &digest);
        row[ACTIVE] = F::from_bool(active);
        let mut sent = content.to_vec();
        sent.extend_from_slice(&out1[..RATE]);
        sent.extend_from_slice(&digest);
        counts.add(&sent);
        let pad = second_block();
        for i in 0..RATE {
            xors.add(out1[i], if i < SECOND { content[FIRST + i] } else { pad[i] as u8 });
        }
        if active {
            inputs.push(in1);
            inputs.push(in2);
        }
    }
    (RowMajorMatrix::new(v, WIDTH), inputs)
}
