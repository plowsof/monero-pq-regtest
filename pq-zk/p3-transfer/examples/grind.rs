//! Time of the grinding alone: BITS (default 28) bits on fresh transcripts, RUNS (default 8) times.
use std::time::Instant;

use p3_challenger::{CanObserve, GrindingChallenger, HashChallenger, SerializingChallenger32};
use p3_koala_bear::KoalaBear;
use pq_p3_transfer::prover::Blake2sHash;

fn main() {
    let bits: usize = std::env::var("BITS").ok().and_then(|v| v.parse().ok()).unwrap_or(28);
    let runs: u32 = std::env::var("RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let mut total = 0.0;
    for r in 0..runs {
        let mut c = SerializingChallenger32::<KoalaBear, _>::new(HashChallenger::<u8, Blake2sHash, 32>::new(vec![], Blake2sHash));
        c.observe(KoalaBear::new(r + 1));
        let t = Instant::now();
        let w = c.grind(bits);
        let s = t.elapsed().as_secs_f64();
        total += s;
        println!("run {r}: witness {w}, {s:.2} s");
    }
    println!("grinding {bits} bits: {:.2} s on average over {runs} runs", total / runs as f64);
}
