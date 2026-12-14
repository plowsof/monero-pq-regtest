//! Where the bytes of a proof go.
use p3_uni_stark::Proof;
use pq_p3_transfer::{prover, sample};

fn sz<T: serde::Serialize>(t: &T) -> usize {
    bincode::serde::encode_to_vec(t, bincode::config::standard()).unwrap().len()
}

fn main() {
    for (i, o) in [(1, 2), (16, 16)] {
        let t = sample::transfer(i, o, 7);
        let bytes = prover::prove(&t).unwrap();
        let n = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
        let (p, _): (Proof<prover::Config>, usize) =
            bincode::serde::decode_from_slice(&bytes[9 + n..], bincode::config::standard()).unwrap();
        let (rv, fri) = &p.opening_proof;
        println!("  hiding random values {}", sz(rv));
        println!("{i} in {o} out: total {} statement {n}", bytes.len());
        println!("  commitments {} ood values {} ", sz(&p.commitments), sz(&p.opened_values));
        println!("  fri commit-phase commits {} final poly {}", sz(&fri.commit_phase_commits), sz(&fri.final_poly));
        for (b, bo) in fri.input_openings.iter().enumerate() {
            let w: Vec<usize> = bo.opened_values[0].iter().map(|v| v.len()).collect();
            println!("  input batch {b} widths {w:?}: values {} paths {}", sz(&bo.opened_values), sz(&bo.opening_proof));
        }
        let (mut v, mut pth) = (0, 0);
        for s in &fri.commit_phase_openings {
            v += sz(&s.sibling_values);
            pth += sz(&s.opening_proof);
        }
        println!("  fri layers ({}): values {v} paths {pth}", fri.commit_phase_openings.len());
    }
}
