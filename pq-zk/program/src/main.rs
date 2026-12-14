//! SP1 guest: proves a hf16_pq migration, a PQ transfer, or an aggregate of such proofs (one proof for many). The witness stays private; only the public values are
//! committed (see GuestPublic).
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input: pq_relation::GuestInput = sp1_zkvm::io::read();
    // an aggregate: every proof it names must verify, for this program's key and those public values
    if let pq_relation::GuestInput::Aggregate(a) = &input {
        for item in &a.items {
            sp1_zkvm::lib::verify::verify_sp1_proof(&a.vk, &pq_relation::sha256(item));
        }
    }
    let public = pq_relation::guest(&input).expect("the relation does not hold");
    sp1_zkvm::io::commit_slice(&public.to_bytes());
}
