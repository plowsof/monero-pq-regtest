//! SP1 guest: proves a hf16_pq migration or a PQ transfer. The witness stays private; only the public values are
//! committed (see GuestPublic).
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input: pq_relation::GuestInput = sp1_zkvm::io::read();
    let public = pq_relation::guest(&input).expect("the relation does not hold");
    sp1_zkvm::io::commit_slice(&public.to_bytes());
}
