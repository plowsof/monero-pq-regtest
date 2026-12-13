//! The witness JSON, as monerod's pq_build_witness writes it (feature "json"; not used in the guest).

use crate::{Input, LegacyOutput, Statement, Witness, MERKLE_DEPTH};
use serde_json::Value;

fn hex_n<const N: usize>(v: &Value, name: &str) -> Result<[u8; N], String> {
    let s = v.get(name).and_then(Value::as_str).ok_or(format!("{name}: missing"))?;
    let b = hex::decode(s).map_err(|e| format!("{name}: {e}"))?;
    b.try_into().map_err(|_| format!("{name}: must be {N} bytes"))
}

fn hex_vec(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = v.get(name).and_then(Value::as_str).ok_or(format!("{name}: missing"))?;
    hex::decode(s).map_err(|e| format!("{name}: {e}"))
}

fn u64_of(v: &Value, name: &str) -> Result<u64, String> {
    v.get(name).and_then(Value::as_u64).ok_or(format!("{name}: missing"))
}

fn bool_of(v: &Value, name: &str) -> Result<bool, String> {
    v.get(name).and_then(Value::as_bool).ok_or(format!("{name}: missing"))
}

/// Reads one entry of pq_build_witness: {"statement": {...}, "witness": {...}}.
pub fn input_from_json(v: &Value) -> Result<Input, String> {
    let s = v.get("statement").ok_or("statement: missing")?;
    let w = v.get("witness").ok_or("witness: missing")?;
    let o = w.get("output").ok_or("witness.output: missing")?;
    let output = LegacyOutput {
        owner_commitment: hex_n(o, "owner_commitment")?,
        amount_commitment: hex_n(o, "amount_commitment")?,
        amount_commitment_valid: bool_of(o, "amount_commitment_valid")?,
        open_amount: u64_of(o, "open_amount")?,
        open_amount_valid: bool_of(o, "open_amount_valid")?,
        tx_key: hex_n(o, "tx_key")?,
        tx_key_valid: bool_of(o, "tx_key_valid")?,
        tx_aux_key: hex_n(o, "tx_aux_key")?,
        tx_aux_key_valid: bool_of(o, "tx_aux_key_valid")?,
        index: u64_of(o, "index")?,
        encrypted_amount: hex_n(o, "encrypted_amount")?,
        encrypted_amount_valid: bool_of(o, "encrypted_amount_valid")?,
        encrypted_mask_long: hex_n(o, "encrypted_mask_long")?,
        encrypted_amount_long: hex_n(o, "encrypted_amount_long")?,
        encrypted_mask_and_amount_long_valid: bool_of(o, "encrypted_mask_and_amount_long_valid")?,
    };
    let path = w.get("merkle_path").and_then(Value::as_array).ok_or("merkle_path: missing")?;
    if path.len() != MERKLE_DEPTH {
        return Err(format!("merkle_path: must have {MERKLE_DEPTH} entries"));
    }
    let mut merkle_path = Vec::with_capacity(MERKLE_DEPTH);
    for p in path {
        let b = hex::decode(p.as_str().ok_or("merkle_path: not a string")?).map_err(|e| e.to_string())?;
        merkle_path.push(b.try_into().map_err(|_| "merkle_path: 32 bytes each")?);
    }
    Ok(Input {
        statement: Statement {
            legacy_key_image: hex_n(s, "legacy_key_image")?,
            pq_owner_commitment: hex_n(s, "pq_owner_commitment")?,
            pq_amount_commitment: hex_n(s, "pq_amount_commitment")?,
            path: u64_of(s, "path")? as u8,
        },
        witness: Witness {
            output,
            leaf_index: u64_of(w, "leaf_index")?,
            merkle_path,
            output_secret_key: hex_n(w, "output_secret_key")?,
            amount: u64_of(w, "amount")?,
            pq_amount_randomness: hex_n(w, "pq_amount_randomness")?,
            amount_mask: hex_n(w, "amount_mask")?,
            amount_mask_valid: bool_of(w, "amount_mask_valid")?,
            view_secret_key: hex_n(w, "view_secret_key")?,
            tx_key_used: bool_of(w, "tx_key_used")?,
            tx_aux_key_used: bool_of(w, "tx_aux_key_used")?,
            view_secret_key_valid: bool_of(w, "view_secret_key_valid")?,
            key_derivation_scheme: u64_of(w, "key_derivation_scheme")? as u8,
            seed_derived: hex_vec(w, "seed_derived")?,
            spend_secret_key: hex_n(w, "spend_secret_key")?,
            subaddress_major: u64_of(w, "subaddress_major")? as u32,
            subaddress_minor: u64_of(w, "subaddress_minor")? as u32,
            address_secret_key: hex_n(w, "address_secret_key")?,
            key_derivation_valid: bool_of(w, "key_derivation_valid")?,
        },
    })
}

pub fn read_input(path: &str) -> Result<Input, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    input_from_json(&v)
}
