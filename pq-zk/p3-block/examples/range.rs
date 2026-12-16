//! One proof for a row of blocks: `range [blocks] [transfers per block]` (RANGE_BATCH blocks proved at once,
//! default 4). Each block's chain starts where the previous block's ended, so block proofs fold into one proof for
//! the whole range, and the block proofs can then be dropped. Blocks are folded in as they arrive, and each block's
//! start is computed natively, so blocks are proved in parallel.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use pq_p3_block::{
    block_statement, block_statement_from, chain_end, fold_unchecked, proof_bytes, prove_block_from, verify, Leaf,
    Node, RangeAccumulator, CHAIN,
};
use pq_p3_transfer::{sample, F};
use rayon::prelude::*;

fn main() {
    let arg = |i: usize, d: usize| std::env::args().nth(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (blocks, per_block) = (arg(1, 3), arg(2, 2));
    let batch: usize = std::env::var("RANGE_BATCH").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    assert!(blocks >= 3, "at least 3 blocks, for the refusal checks");
    let shapes = [(1, 2), (2, 2), (1, 1), (2, 1)];
    let total = Instant::now();

    let mut acc = RangeAccumulator::new();
    let mut statements: Vec<Vec<F>> = Vec::new();
    let mut start = [F::default(); CHAIN];
    let (mut block_bytes, mut prove_time, mut push_time, mut max_push) =
        (0usize, Duration::ZERO, Duration::ZERO, Duration::ZERO);
    let mut first: Vec<Node> = Vec::new(); // the first 3 blocks, kept for the refusal checks
    let mut checked = false;
    for b0 in (0..blocks).step_by(batch) {
        let n = batch.min(blocks - b0);
        let t = Instant::now();
        let leaves: Vec<Vec<Leaf>> = (b0..b0 + n)
            .into_par_iter()
            .map(|b| {
                (0..per_block)
                    .map(|j| {
                        let i = b * per_block + j;
                        let (x, y) = shapes[i % shapes.len()];
                        Leaf::prove(&sample::transfer(x, y, i as u64 + 1)).unwrap()
                    })
                    .collect()
            })
            .collect();
        // each block's start, natively: the previous block's end
        let mut starts = Vec::with_capacity(n);
        for ls in &leaves {
            starts.push(start);
            start = chain_end(&block_statement_from(start, ls.iter().map(|l| &l.statement[..])));
        }
        let nodes: Vec<Node> = leaves
            .par_iter()
            .zip(starts.par_iter())
            .map(|(ls, s)| prove_block_from(*s, ls, &mut |_| {}).unwrap())
            .collect();
        prove_time += t.elapsed();
        for ls in &leaves {
            statements.extend(ls.iter().map(|l| l.statement.clone()));
        }
        drop(leaves);
        for node in nodes {
            block_bytes += proof_bytes(&node);
            if !checked {
                first.push(node);
                if first.len() == 3 {
                    refusals(&first);
                    for node in first.drain(..) {
                        push(&mut acc, node, &mut push_time, &mut max_push);
                    }
                    checked = true;
                }
                continue;
            }
            push(&mut acc, node, &mut push_time, &mut max_push);
        }
        println!("blocks {}-{} proved ({} at once): {:.1?}", b0, b0 + n - 1, n, t.elapsed());
    }
    let t = Instant::now();
    let range = acc.finish().unwrap();
    let finish = t.elapsed();

    let expected = block_statement(statements.iter().map(|s| &s[..]));
    assert_eq!(range.statement, expected, "range statement is not the chain of all its transfers");
    let t = Instant::now();
    verify(&range, &expected).expect("the range proof");
    let check = t.elapsed();
    statement_refusals(&range, &statements, per_block);

    println!(
        "range proof: {} bytes for {} blocks ({} transfers), replacing {} bytes of block proofs; check {:.1?}",
        proof_bytes(&range),
        blocks,
        statements.len(),
        block_bytes,
        check
    );
    println!(
        "making the block proofs: {:.1?} ({:.2?} a block); folding each new block in: {:.2?} on average, {:.1?} at most; \
         after the last block: {:.1?}; total {:.1?}",
        prove_time,
        prove_time / blocks as u32,
        push_time / blocks as u32,
        max_push,
        finish,
        total.elapsed()
    );
}

fn push(acc: &mut RangeAccumulator, node: Node, total: &mut Duration, max: &mut Duration) {
    let t = Instant::now();
    acc.push(node).unwrap();
    let d = t.elapsed();
    *total += d;
    *max = (*max).max(d);
}

/// Blocks out of order, left out or twice are refused before folding; folding two blocks whose chains do not join
/// fails in the circuit even without that check.
fn refusals(b: &[Node]) {
    let after0 = RangeAccumulator::starting_after(chain_end(&b[0].statement));
    assert!(after0.check_next(&b[1]).is_ok());
    assert!(after0.check_next(&b[2]).is_err(), "a block left out accepted");
    assert!(after0.check_next(&b[0]).is_err(), "a block twice accepted");
    let after1 = RangeAccumulator::starting_after(chain_end(&b[1].statement));
    assert!(after1.check_next(&b[0]).is_err(), "blocks out of order accepted");
    println!("refused before folding: a block left out, a block twice, blocks out of order");

    // the circuit itself: fold block 0 with block 2 (block 1 left out)
    let t = Instant::now();
    let refused = match catch_unwind(AssertUnwindSafe(|| fold_unchecked(&b[0], &b[2]))) {
        Err(_) => "the prover panicked".to_string(),
        Ok(Err(e)) => format!("the prover returned an error: {}", e.chars().take(300).collect::<String>()),
        Ok(Ok(n)) => {
            assert!(verify(&n, &n.statement).is_err(), "the circuit folded blocks whose chains do not join");
            "the proof does not verify".to_string()
        }
    };
    println!("refused in the circuit: blocks whose chains do not join ({refused}; {:.1?})", t.elapsed());
}

/// The finished range proof against wrong statements: a block left out, a block twice, blocks swapped, another
/// start, a forged count.
fn statement_refusals(range: &Node, s: &[Vec<F>], per_block: usize) {
    let st = |v: &[&Vec<F>]| block_statement(v.iter().map(|x| &x[..]));
    let all: Vec<&Vec<F>> = s.iter().collect();
    let k = all.len();
    let fewer = st(&all[..k - per_block]);
    let mut twice = all.clone();
    twice.extend_from_slice(&all[k - per_block..]);
    let mut swapped = all.clone();
    for j in 0..per_block {
        swapped.swap(j, per_block + j);
    }
    let mut other_start = [F::default(); CHAIN];
    other_start[0] = F::new(1);
    let moved = block_statement_from(other_start, all.iter().map(|x| &x[..]));
    let mut count = st(&all);
    count[2 * CHAIN] += F::new(1);
    for (name, wrong) in [
        ("a block left out", fewer),
        ("a block twice", st(&twice)),
        ("blocks swapped", st(&swapped)),
        ("another start", moved),
        ("a forged count", count),
    ] {
        assert!(verify(range, &wrong).is_err(), "accepted: {name}");
    }
    println!("refused by the range proof: a block left out, a block twice, blocks swapped, another start, a forged count");
}
