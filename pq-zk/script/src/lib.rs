//! Shared by pq-prove, pq-verify, pq-exec and pq-wallet.

use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{ProvingKey, SP1ProofWithPublicValues, SP1Stdin};

pub use pq_relation::json::{input_from_json, read_input};
use pq_relation::{GuestInput, GuestPublic};

pub const ELF: sp1_sdk::Elf = sp1_sdk::include_elf!("pq-migration-program");

#[derive(Debug, Default)]
pub struct ProveStats {
    pub cycles: u64,
    pub setup_ms: u128,
    pub prove_ms: u128,
    pub verify_ms: u128,
    pub proof_bytes: usize,
}

impl ProveStats {
    pub fn print(&self, mode: &str) {
        println!("cycles: {}", self.cycles);
        println!("setup_ms: {}", self.setup_ms); // client, execution and keys
        println!("mode: {mode}");
        println!("prove_ms: {}", self.prove_ms);
        println!("verify_ms: {}", self.verify_ms);
        println!("proof_bytes: {}", self.proof_bytes);
    }
}

/// Runs the guest without proving: cycle count, syscall count and the public values.
pub fn execute(input: &GuestInput) -> Result<(GuestPublic, u64, u64), String> {
    pq_relation::guest(input).map_err(|e| format!("the relation does not hold: {e}"))?;
    let mut stdin = SP1Stdin::new();
    stdin.write(input);
    let client = ProverClient::builder().cpu().build();
    let (public, report) = client.execute(ELF, stdin).run().map_err(|e| format!("execution failed: {e}"))?;
    let public = GuestPublic::from_bytes(&public.to_vec()).ok_or("bad public values")?;
    Ok((public, report.total_instruction_count(), report.total_syscall_count()))
}

/// Proves the guest on this input as a STARK ("core" or "compressed"; the groth16/plonk wraps are not post-quantum)
/// and checks the new proof. Returns the proof file bytes (what pq-verify reads) and the public values.
pub fn prove(input: &GuestInput, mode: &str) -> Result<(Vec<u8>, GuestPublic, ProveStats), String> {
    if mode != "core" && mode != "compressed" {
        return Err(format!("mode must be core or compressed (STARKs only), not {mode}"));
    }
    pq_relation::guest(input).map_err(|e| format!("the relation does not hold: {e}"))?;
    let mut stdin = SP1Stdin::new();
    stdin.write(input);
    // one client for the cycle count, the setup and the proof: building it is the slow part of starting
    let start = std::time::Instant::now();
    let client = ProverClient::builder().cpu().build();
    let (_, report) = client.execute(ELF, stdin.clone()).run().map_err(|e| format!("execution failed: {e}"))?;
    let mut stats = ProveStats { cycles: report.total_instruction_count(), ..Default::default() };
    let pk = client.setup(ELF).map_err(|e| format!("setup failed: {e}"))?;
    stats.setup_ms = start.elapsed().as_millis();

    let start = std::time::Instant::now();
    let request = client.prove(&pk, stdin);
    let proof = if mode == "core" { request.core().run() } else { request.compressed().run() }
        .map_err(|e| format!("proving failed: {e}"))?;
    stats.prove_ms = start.elapsed().as_millis();

    let start = std::time::Instant::now();
    client.verify(&proof, pk.verifying_key(), None).map_err(|e| format!("the new proof does not verify: {e}"))?;
    stats.verify_ms = start.elapsed().as_millis();

    let public = GuestPublic::from_bytes(&proof.public_values.to_vec()).ok_or("bad public values")?;
    let bytes = proof_bytes(&proof)?;
    stats.proof_bytes = bytes.len();
    // PQ_SAVE_PROOFS=<dir>: keep a copy of every proof (for size studies)
    if let Ok(dir) = std::env::var("PQ_SAVE_PROOFS") {
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("proof-{}.bin", rand_suffix())), &bytes);
    }
    Ok((bytes, public, stats))
}

/// The proof file format of SP1ProofWithPublicValues::save.
pub fn proof_bytes(proof: &SP1ProofWithPublicValues) -> Result<Vec<u8>, String> {
    let path = std::env::temp_dir().join(format!("pq-proof-{}-{}.bin", std::process::id(), rand_suffix()));
    proof.save(&path).map_err(|e| format!("saving the proof failed: {e}"))?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string());
    let _ = std::fs::remove_file(&path);
    bytes
}

fn rand_suffix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}
