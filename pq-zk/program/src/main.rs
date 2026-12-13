//! SP1 guest: proves the hf16_pq migration relation. The witness stays private; only the legacy root, the key
//! image, the new output's commitments and the path are committed.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input: pq_relation::Input = sp1_zkvm::io::read();
    let public = pq_relation::relation(&input).expect("the migration relation does not hold");
    sp1_zkvm::io::commit_slice(&public.to_bytes());
}
