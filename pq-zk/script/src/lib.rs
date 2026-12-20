//! Shared by pq-prove, pq-verify, pq-exec and pq-wallet.

use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{HashableKey, ProvingKey, SP1Proof, SP1ProofWithPublicValues, SP1Stdin};

pub use pq_relation::json::{input_from_json, read_input};
use pq_relation::{GuestInput, GuestPublic};

pub mod jamtis;

pub const ELF: sp1_sdk::Elf = sp1_sdk::include_elf!("pq-migration-program");

#[derive(Debug, Default)]
pub struct ProveStats {
    pub cycles: u64,
    pub setup_ms: u128,
    pub prove_ms: u128,
    pub verify_ms: u128,
    pub proof_bytes: usize,
    pub raw_bytes: usize,
    pub compress_ms: u128,
}

impl ProveStats {
    pub fn print(&self, mode: &str) {
        println!("cycles: {}", self.cycles);
        println!("setup_ms: {}", self.setup_ms); // client, execution and keys
        println!("mode: {mode}");
        println!("prove_ms: {}", self.prove_ms);
        println!("verify_ms: {}", self.verify_ms);
        println!("proof_bytes: {}", self.proof_bytes);
        println!("raw_bytes: {}", self.raw_bytes);
        println!("compress_ms: {}", self.compress_ms);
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
    prove_with(input, mode, &[])
}

/// As prove, with the compressed proofs an aggregate covers. An aggregate's vk is filled in here.
pub fn prove_with(
    input: &GuestInput,
    mode: &str,
    inner: &[SP1ProofWithPublicValues],
) -> Result<(Vec<u8>, GuestPublic, ProveStats), String> {
    if mode == "dedicated" {
        return match input {
            GuestInput::Transfer(t) => prove_dedicated(t),
            GuestInput::Migration(m) => {
                // a batch of one bound to no notes: pq-verify reads it back as one migration
                let (bytes, public, stats) = prove_migrations(&pq_relation::MigrationBatch { inputs: vec![m.clone()], notes_hash: [0; 32] })?;
                let GuestPublic::MigrationBatch(mut b) = public else { unreachable!() };
                Ok((bytes, GuestPublic::Migration(b.items.remove(0)), stats))
            }
            GuestInput::MigrationBatch(b) => prove_migrations(b),
            GuestInput::Aggregate(_) => Err("the dedicated provers do not aggregate".into()),
        };
    }
    if mode != "core" && mode != "compressed" {
        return Err(format!("mode must be dedicated, core or compressed (STARKs only), not {mode}"));
    }
    pq_relation::guest(input).map_err(|e| format!("the relation does not hold: {e}"))?;
    // one client for the cycle count, the setup and the proof: building it is the slow part of starting
    let start = std::time::Instant::now();
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(ELF).map_err(|e| format!("setup failed: {e}"))?;
    let mut input = input.clone();
    if let GuestInput::Aggregate(a) = &mut input {
        a.vk = pk.verifying_key().hash_u32();
    }
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    for p in inner {
        let SP1Proof::Compressed(c) = &p.proof else { return Err("only compressed proofs can be aggregated".into()) };
        stdin.write_proof(c.as_ref().clone(), pk.verifying_key().vk.clone());
    }
    let (_, report) = client.execute(ELF, stdin.clone()).run().map_err(|e| format!("execution failed: {e}"))?;
    let mut stats = ProveStats { cycles: report.total_instruction_count(), ..Default::default() };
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
    let raw = proof_bytes(&proof)?;
    stats.raw_bytes = raw.len();
    let start = std::time::Instant::now();
    let bytes = compress_proof(&raw)?;
    stats.compress_ms = start.elapsed().as_millis();
    stats.proof_bytes = bytes.len();
    // PQ_SAVE_PROOFS=<dir>: keep a copy of every proof (for size studies)
    if let Ok(dir) = std::env::var("PQ_SAVE_PROOFS") {
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("proof-{}.bin", rand_suffix())), &bytes);
    }
    Ok((bytes, public, stats))
}

/// A transfer proved with the dedicated STARK (Plonky3, zero-knowledge): much smaller and faster than SP1.
fn prove_dedicated(t: &pq_relation::transfer::Transfer) -> Result<(Vec<u8>, GuestPublic, ProveStats), String> {
    use pq_p3_transfer as p3;
    let public = pq_relation::guest(&GuestInput::Transfer(t.clone())).map_err(|e| format!("the relation does not hold: {e}"))?;
    let witness = p3::Transfer {
        pq_root: t.pq_root,
        inputs: t
            .inputs
            .iter()
            .map(|i| p3::Input {
                spend_key: i.spend_key,
                image_key: i.image_key,
                rho: i.rho,
                amount: i.amount,
                randomness: i.randomness,
                leaf_index: u32::try_from(i.leaf_index).unwrap_or(u32::MAX),
                path: i.merkle_path.clone(),
            })
            .collect(),
        outputs: t
            .outputs
            .iter()
            .map(|o| p3::Output { owner_commitment: o.owner_commitment, amount: o.amount, randomness: o.randomness })
            .collect(),
        fee: t.fee,
        notes_hash: t.notes_hash,
    };
    let mut stats = ProveStats::default();
    let start = std::time::Instant::now();
    let bytes = p3::prover::prove(&witness)?;
    stats.prove_ms = start.elapsed().as_millis();
    let start = std::time::Instant::now();
    let proved = p3::prover::verify(&bytes).map_err(|e| format!("the new proof does not verify: {e}"))?;
    stats.verify_ms = start.elapsed().as_millis();
    if GuestPublic::Transfer(proved) != public {
        return Err("the proof is for another statement".into());
    }
    stats.proof_bytes = bytes.len();
    stats.raw_bytes = bytes.len();
    Ok((bytes, public, stats))
}

/// Migrations proved with our own STARK (BLAKE2s, 128 bits): one proof for the whole batch.
fn prove_migrations(b: &pq_relation::MigrationBatch) -> Result<(Vec<u8>, GuestPublic, ProveStats), String> {
    use pq_p3_migration::prover as mp;
    let public = pq_relation::guest(&GuestInput::MigrationBatch(b.clone())).map_err(|e| format!("the relation does not hold: {e}"))?;
    let settings = mp::Settings::default();
    let mut stats = ProveStats::default();
    let start = std::time::Instant::now();
    // a polyseed derivation in segments of PQ_POLYSEED_PIECE rounds (default 500: about 14 GB of memory), bundled
    let piece = std::env::var("PQ_POLYSEED_PIECE").ok().and_then(|v| v.parse().ok()).unwrap_or(500);
    let bytes = pq_p3_migration::segment::prove_any(b, &settings, piece)?;
    stats.prove_ms = start.elapsed().as_millis();
    let start = std::time::Instant::now();
    let proved = pq_p3_migration::segment::verify_any(&bytes, &settings).map_err(|e| format!("the new proof does not verify: {e}"))?;
    stats.verify_ms = start.elapsed().as_millis();
    if GuestPublic::MigrationBatch(proved) != public {
        return Err("the proof is for another statement".into());
    }
    stats.proof_bytes = bytes.len();
    stats.raw_bytes = bytes.len();
    Ok((bytes, public, stats))
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// Largest proof pq-verify unpacks: a compressed SP1 proof is about 1.3 MB.
pub const MAX_PROOF_BYTES: usize = 16 << 20;
/// zstd level of the proofs that are sent: 19 makes a proof about 38% smaller in about a second.
pub const ZSTD_LEVEL: i32 = 19;

/// A proof as it is sent: the proof file, zstd-compressed.
pub fn compress_proof(raw: &[u8]) -> Result<Vec<u8>, String> {
    zstd::bulk::compress(raw, ZSTD_LEVEL).map_err(|e| format!("compressing the proof failed: {e}"))
}

/// The proof file of a proof as it was sent: unpacks zstd (at most MAX_PROOF_BYTES); other bytes are taken as is.
pub fn unpack_proof(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(&ZSTD_MAGIC) {
        zstd::bulk::decompress(bytes, MAX_PROOF_BYTES).map_err(|e| format!("bad zstd proof: {e}"))
    } else if bytes.len() > MAX_PROOF_BYTES {
        Err("proof too big".into())
    } else {
        Ok(bytes.to_vec())
    }
}

/// Reads a proof file, compressed or not.
pub fn read_proof(path: &str) -> Result<SP1ProofWithPublicValues, String> {
    proof_from_bytes(&std::fs::read(path).map_err(|e| e.to_string())?)
}

/// A proof as sent (zstd or not).
pub fn proof_from_bytes(bytes: &[u8]) -> Result<SP1ProofWithPublicValues, String> {
    bincode::deserialize(&unpack_proof(bytes)?).map_err(|e| format!("not a proof: {e}"))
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

#[cfg(test)]
mod tests {
    #[test]
    fn proof_compression_round_trip() {
        let raw: Vec<u8> = (0..200_000u32).flat_map(|i| (i % 1000).to_le_bytes()).collect();
        let packed = super::compress_proof(&raw).unwrap();
        assert!(packed.len() < raw.len());
        assert_eq!(super::unpack_proof(&packed).unwrap(), raw);
        assert_eq!(super::unpack_proof(&raw).unwrap(), raw);
        let mut bad = packed.clone();
        bad.truncate(packed.len() / 2);
        assert!(super::unpack_proof(&bad).is_err());
        let bomb = super::compress_proof(&vec![0u8; super::MAX_PROOF_BYTES + 1]).unwrap();
        assert!(super::unpack_proof(&bomb).is_err());
    }
}
