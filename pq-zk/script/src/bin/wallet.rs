//! pq-wallet: the post-quantum wallet of the proof of concept. Regtest only; the wallet file is not encrypted.
//!
//!   pq-wallet <file> new [--seed-derived HEX]   new wallet; from a legacy seed's seed_derived_bytes, or random
//!   pq-wallet <file> address                    the PQ address (hex: address key, ML-KEM-768 key, checksum)
//!   pq-wallet <file> refresh | balance          scan the PQ outputs of the daemon
//!   pq-wallet <file> migrate (--words "25 words" | --scheme S --seed-derived HEX | --keys SPEND VIEW
//!                            | --spend-key SPEND VIEW)
//!                            [--only KEY_IMAGE,...] [--batch N]
//!                                                prove (STARK) and submit the migration of every legacy output,
//!                                                N outputs per proof (default and most: 64)
//!   pq-wallet <file> transfer <PQ address> <amount> [--fee N] [--save-request FILE]
//!                                                prove (STARK) and submit a PQ transfer
//!   migrate and transfer: --save-request FILE keeps the request; with --no-submit it is only saved (for
//!   pq-aggregate, which proves many requests as one)
//! Options: --daemon http://127.0.0.1:28081 (the unrestricted RPC port), --mode compressed|core (migrations),
//! --transfer-mode dedicated|compressed|core (transfers; dedicated: the Plonky3 STARK, zero-knowledge).
//!
//! Keys, from a 32-byte master secret: spend key k = H("pq_spend_key" || master); address key apk = H("pq_apk" || k);
//! ML-KEM-768 decapsulation key from the 64-byte seed H("pq_kem_d" || master) || H("pq_kem_z" || master).
//! Notes (one per output, so its owner finds it): ML-KEM-768 ciphertext || (rho, amount, randomness) encrypted with a
//! Keccak stream under H("pq_note_key" || shared key) || 16-byte Keccak MAC. A migration pays the wallet itself, so
//! its note is a 40-byte self-note (pq_relation::selfnote): no KEM, rho and randomness come from k and the key image.

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed, B32};
use pq_relation::transfer::{self as tr, NewOutput, SpentOutput, Transfer};
use pq_relation::{kdf, keccak, selfnote, GuestInput, GuestPublic, MigrationBatch, MAX_BATCH};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const PLAIN_LEN: usize = 72;
const NOTE_LEN: usize = CT_LEN + PLAIN_LEN + 16;

#[derive(Serialize, Deserialize, Clone)]
struct Owned {
    index: u64,
    owner_commitment: String,
    amount_commitment: String,
    rho: String,
    amount: u64,
    randomness: String,
    key_image: String,
    spent: bool,
    origin: String,
}

#[derive(Serialize, Deserialize, Default)]
struct WalletFile {
    master: String,
    leaves: Vec<String>,
    outputs: Vec<Owned>,
}

struct Keys {
    k: [u8; 32],
    apk: [u8; 32],
    dk: DecapsulationKey,
    ek: Vec<u8>,
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("pq-wallet: {msg}");
    std::process::exit(1);
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).unwrap_or_else(|e| die(e));
    b
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die(format!("not 32 bytes of hex: {s}")))
}

fn keys(master: &[u8; 32]) -> Keys {
    let k = keccak(&[b"pq_spend_key", master]);
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&keccak(&[b"pq_kem_d", master]));
    seed[32..].copy_from_slice(&keccak(&[b"pq_kem_z", master]));
    let dk = DecapsulationKey::from_seed(Seed::from(seed));
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    Keys { k, apk: tr::apk(&k), dk, ek }
}

fn address(keys: &Keys) -> String {
    let mut b = keys.apk.to_vec();
    b.extend_from_slice(&keys.ek);
    let check = keccak(&[&b]);
    b.extend_from_slice(&check[..4]);
    format!("pq1{}", hex::encode(b))
}

fn parse_address(s: &str) -> ([u8; 32], Vec<u8>) {
    let b = s.strip_prefix("pq1").and_then(|h| hex::decode(h).ok()).unwrap_or_else(|| die("not a PQ address"));
    if b.len() != 32 + EK_LEN + 4 || keccak(&[&b[..32 + EK_LEN]])[..4] != b[32 + EK_LEN..] {
        die("bad PQ address (length or checksum)");
    }
    (b[..32].try_into().unwrap(), b[32..32 + EK_LEN].to_vec())
}

fn stream(key: &[u8; 32], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let block = keccak(&[b"pq_note_stream", key, &[i as u8]]);
        for (d, s) in chunk.iter_mut().zip(block.iter()) {
            *d ^= s;
        }
    }
}

fn encrypt_note(ek: &[u8], rho: &[u8; 32], amount: u64, randomness: &[u8; 32]) -> Vec<u8> {
    let key: ml_kem::Key<EncapsulationKey> = ek.try_into().unwrap_or_else(|_| die("bad ML-KEM key"));
    let ek = EncapsulationKey::new(&key).unwrap_or_else(|_| die("bad ML-KEM key"));
    let (ct, shared) = ek.encapsulate_deterministic(&B32::from(random32()));
    let key = keccak(&[b"pq_note_key", shared.as_slice()]);
    let mut plain = Vec::with_capacity(PLAIN_LEN);
    plain.extend_from_slice(rho);
    plain.extend_from_slice(&amount.to_le_bytes());
    plain.extend_from_slice(randomness);
    stream(&key, &mut plain);
    let tag = keccak(&[b"pq_note_mac", &key, &plain]);
    [ct.as_slice(), &plain, &tag[..16]].concat()
}

fn decrypt_note(dk: &DecapsulationKey, note: &[u8]) -> Option<([u8; 32], u64, [u8; 32])> {
    if note.len() != NOTE_LEN {
        return None;
    }
    let ct: Ciphertext = note[..CT_LEN].try_into().ok()?;
    let shared = dk.decapsulate(&ct);
    let key = keccak(&[b"pq_note_key", shared.as_slice()]);
    let body = &note[CT_LEN..CT_LEN + PLAIN_LEN];
    if keccak(&[b"pq_note_mac", &key, body])[..16] != note[CT_LEN + PLAIN_LEN..] {
        return None;
    }
    let mut plain = body.to_vec();
    stream(&key, &mut plain);
    Some((plain[..32].try_into().ok()?, u64::from_le_bytes(plain[32..40].try_into().ok()?), plain[40..72].try_into().ok()?))
}

/// JSON-RPC over plain HTTP to the local daemon.
fn rpc(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let host = url.strip_prefix("http://").ok_or("the daemon URL must start with http://")?.trim_end_matches('/');
    let body = json!({"jsonrpc": "2.0", "id": 0, "method": method, "params": params}).to_string();
    let mut s = std::net::TcpStream::connect(host).map_err(|e| format!("cannot reach {host}: {e}"))?;
    write!(s, "POST /json_rpc HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
        .and_then(|_| s.write_all(body.as_bytes()))
        .map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    s.read_to_end(&mut response).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&response);
    let json_start = text.find("\r\n\r\n").ok_or("bad HTTP response")? + 4;
    let v: Value = serde_json::from_str(&text[json_start..]).map_err(|e| format!("bad JSON from {method}: {e}"))?;
    if let Some(e) = v.get("error") {
        return Err(format!("{method}: {}", e["message"].as_str().unwrap_or("error")));
    }
    Ok(v["result"].clone())
}

fn load(path: &str) -> WalletFile {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
    serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{path}: {e}")))
}

fn save(path: &str, w: &WalletFile) {
    std::fs::write(path, serde_json::to_string_pretty(w).unwrap()).unwrap_or_else(|e| die(format!("{path}: {e}")));
}

fn refresh(w: &mut WalletFile, keys: &Keys, daemon: &str) {
    let first = rpc(daemon, "pq_get_outputs", json!({"start": 0, "count": 1})).unwrap_or_else(|e| die(e));
    let total = first["total"].as_u64().unwrap_or(0);
    // after a rollback of the PQ state, or another chain: scan again from the start
    let mut rescan = (total as usize) < w.leaves.len();
    if !rescan && !w.leaves.is_empty() {
        let o = &rpc(daemon, "pq_get_outputs", json!({"start": w.leaves.len() - 1, "count": 1})).unwrap_or_else(|e| die(e))["outputs"][0];
        let leaf = tr::pq_leaf(&h32(o["owner_commitment"].as_str().unwrap_or("")), &h32(o["amount_commitment"].as_str().unwrap_or("")));
        rescan = hex::encode(leaf) != w.leaves[w.leaves.len() - 1];
    }
    if rescan {
        w.leaves.clear();
        w.outputs.clear();
    }
    while (w.leaves.len() as u64) < total {
        let r = rpc(daemon, "pq_get_outputs", json!({"start": w.leaves.len(), "count": 1000})).unwrap_or_else(|e| die(e));
        let outs = r["outputs"].as_array().cloned().unwrap_or_default();
        if outs.is_empty() {
            break;
        }
        for o in outs {
            let index = o["index"].as_u64().unwrap();
            let owner = h32(o["owner_commitment"].as_str().unwrap());
            let amount_c = h32(o["amount_commitment"].as_str().unwrap());
            w.leaves.push(hex::encode(tr::pq_leaf(&owner, &amount_c)));
            let note = hex::decode(o["note"].as_str().unwrap_or("")).unwrap_or_default();
            let opened = decrypt_note(&keys.dk, &note).or_else(|| {
                selfnote::open(&keys.k, &note).map(|(ki, a)| (selfnote::rho(&keys.k, &ki), a, selfnote::randomness(&keys.k, &ki)))
            });
            if let Some((rho, amount, r)) = opened {
                if tr::owner_commitment(&keys.apk, &rho) == owner && tr::amount_commitment(amount, &r) == amount_c {
                    w.outputs.push(Owned {
                        index,
                        owner_commitment: hex::encode(owner),
                        amount_commitment: hex::encode(amount_c),
                        rho: hex::encode(rho),
                        amount,
                        randomness: hex::encode(r),
                        key_image: hex::encode(tr::key_image(&keys.k, index)),
                        spent: false,
                        origin: o["origin"].as_str().unwrap_or("").to_string(),
                    });
                }
            }
        }
    }
    let unspent: Vec<String> = w.outputs.iter().filter(|o| !o.spent).map(|o| o.key_image.clone()).collect();
    if !unspent.is_empty() {
        let r = rpc(daemon, "pq_key_images_spent", json!({"key_images": unspent})).unwrap_or_else(|e| die(e));
        let spent: Vec<bool> = r["spent"].as_array().map(|a| a.iter().map(|b| b.as_bool().unwrap_or(false)).collect()).unwrap_or_default();
        for (ki, s) in unspent.iter().zip(spent) {
            if s {
                if let Some(o) = w.outputs.iter_mut().find(|o| &o.key_image == ki) {
                    o.spent = true;
                }
            }
        }
    }
}

fn balance(w: &WalletFile) -> (u64, usize) {
    let unspent: Vec<&Owned> = w.outputs.iter().filter(|o| !o.spent).collect();
    (unspent.iter().map(|o| o.amount).sum(), unspent.len())
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn opt2<'a>(args: &'a [String], name: &str) -> Option<(&'a str, &'a str)> {
    let i = args.iter().position(|a| a == name)?;
    Some((args.get(i + 1)?.as_str(), args.get(i + 2)?.as_str()))
}

fn migrate(w: &mut WalletFile, keys: &Keys, daemon: &str, mode: &str, args: &[String]) {
    let mut params = json!({});
    if let Some(words) = opt(args, "--words") {
        params = json!({"path": "seed", "seed": words});
    } else if let (Some(scheme), Some(seed_hex)) = (opt(args, "--scheme"), opt(args, "--seed-derived")) {
        let s = kdf::scheme_from_name(scheme).unwrap_or_else(|| die(format!("unknown scheme {scheme}")));
        let seed = hex::decode(seed_hex).unwrap_or_else(|_| die("--seed-derived must be hex"));
        let (spend, view) = kdf::derive_keys(s, &seed).unwrap_or_else(|| die("these seed bytes give no keys for this scheme"));
        params = json!({"path": "seed", "scheme": scheme, "seed_derived": seed_hex,
                        "spend_secret_key": hex::encode(spend), "view_secret_key": hex::encode(view)});
    } else if let Some((spend, view)) = opt2(args, "--keys") {
        params = json!({"path": "spend_key_and_view_key", "spend_secret_key": spend, "view_secret_key": view});
    } else if let Some((spend, view)) = opt2(args, "--spend-key") {
        params = json!({"path": "spend_key", "spend_secret_key": spend, "view_secret_key": view});
    } else {
        die("migrate needs --words, --scheme with --seed-derived, --keys or --spend-key");
    }
    if let Some(only) = opt(args, "--only") {
        params["key_images"] = json!(only.split(',').collect::<Vec<_>>());
    }
    if let Some(m) = opt(args, "--subaddress-minor-max") {
        params["subaddress_minor_max"] = json!(m.parse::<u32>().unwrap_or(50));
    }
    let batch_size = opt(args, "--batch").map(|b| b.parse::<usize>().unwrap_or_else(|_| die("--batch N"))).unwrap_or(MAX_BATCH);
    if batch_size == 0 || batch_size > MAX_BATCH {
        die(format!("--batch is 1 to {MAX_BATCH}"));
    }
    let listed = rpc(daemon, "pq_build_witness", params.clone()).unwrap_or_else(|e| die(e));
    let entries = listed["migrations"].as_array().cloned().unwrap_or_default();
    let mut todo = Vec::new();
    for e in &entries {
        let ki = e["key_image"].as_str().unwrap_or("").to_string();
        if e["accepted"].as_bool().unwrap_or(false) {
            todo.push(ki);
        } else {
            println!("skipped {ki}: {}", e["reason"].as_str().unwrap_or(""));
        }
    }
    let save = opt(args, "--save-request");
    let no_submit = args.iter().any(|a| a == "--no-submit");
    if no_submit && save.is_none() {
        die("--no-submit needs --save-request FILE");
    }
    let mut done = 0;
    for (n, chunk) in todo.chunks(batch_size).enumerate() {
        // each new output gets its own owner commitment (rho from k and the key image), so they do not look alike
        let mut inputs = Vec::new();
        let mut notes = Vec::new();
        let mut amounts = Vec::new();
        for ki in chunk {
            let ki_bytes = h32(ki);
            let mut p = params.clone();
            p["key_images"] = json!([ki]);
            p["pq_owner_commitment"] = json!(hex::encode(tr::owner_commitment(&keys.apk, &selfnote::rho(&keys.k, &ki_bytes))));
            let built = rpc(daemon, "pq_build_witness", p).unwrap_or_else(|e| die(e));
            let entry = &built["migrations"][0];
            let witness: Value = serde_json::from_str(entry["witness_json"].as_str().unwrap_or("")).unwrap_or_else(|e| die(e));
            let mut input = pq_zk_tools::input_from_json(&witness).unwrap_or_else(|e| die(e));
            let amount = input.witness.amount;
            input.witness.pq_amount_randomness = selfnote::randomness(&keys.k, &ki_bytes);
            input.statement.pq_amount_commitment = tr::amount_commitment(amount, &input.witness.pq_amount_randomness);
            notes.push(selfnote::make(&keys.k, &ki_bytes, amount));
            amounts.push(amount);
            inputs.push(input);
        }
        let batch = MigrationBatch { inputs, notes_hash: tr::notes_hash(&notes) };
        let (proof, _, stats) = pq_zk_tools::prove(&GuestInput::MigrationBatch(batch), mode).unwrap_or_else(|e| die(e));
        let notes_hex: Vec<String> = notes.iter().map(hex::encode).collect();
        let request = json!({"proof": hex::encode(&proof), "notes": notes_hex});
        if let Some(path) = save {
            let path = if n == 0 { path.to_string() } else { format!("{path}.{n}") };
            std::fs::write(&path, json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_migration", "params": request}).to_string())
                .unwrap_or_else(|e| die(e));
        }
        if no_submit {
            println!(
                "saved: {} migrations, cycles {}, setup_ms {}, prove_ms {}, proof_bytes {}, raw_bytes {}",
                chunk.len(), stats.cycles, stats.setup_ms, stats.prove_ms, stats.proof_bytes, stats.raw_bytes
            );
            continue;
        }
        let r = rpc(daemon, "pq_submit_migration", request).unwrap_or_else(|e| die(e));
        let results = r["migrations"].as_array().cloned().unwrap_or_default();
        let status = rpc(daemon, "pq_migration_status", json!({"key_images": chunk})).unwrap_or_else(|e| die(e));
        for (i, ki) in chunk.iter().enumerate() {
            let m = results.iter().find(|m| m["key_image"].as_str() == Some(ki.as_str())).unwrap_or(&Value::Null);
            if !m["accepted"].as_bool().unwrap_or(false) {
                die(format!("migration of {ki} refused: {}", m["reason"].as_str().unwrap_or("no answer")));
            }
            println!("migration {ki}: amount {}, {}", amounts[i], status["statuses"][i]["status"].as_str().unwrap_or("?"));
            done += 1;
        }
        println!(
            "batch: {} migrations, cycles {}, setup_ms {}, prove_ms {}, proof_bytes {}, raw_bytes {}, compress_ms {}, note_bytes {}, daemon_verify_ms {}",
            chunk.len(),
            stats.cycles,
            stats.setup_ms,
            stats.prove_ms,
            stats.proof_bytes,
            stats.raw_bytes,
            stats.compress_ms,
            notes.iter().map(Vec::len).sum::<usize>(),
            results.first().map(|m| m["verify_ms"].clone()).unwrap_or(Value::Null)
        );
    }
    if no_submit {
        return;
    }
    println!("migrated: {done}");
    refresh(w, keys, daemon);
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn transfer(w: &mut WalletFile, keys: &Keys, daemon: &str, mode: &str, to: &str, amount: u64, fee: u64, save: Option<&str>, no_submit: bool) {
    if no_submit && save.is_none() {
        die("--no-submit needs --save-request FILE");
    }
    refresh(w, keys, daemon);
    let (to_apk, to_ek) = parse_address(to);
    let mut unspent: Vec<Owned> = w.outputs.iter().filter(|o| !o.spent).cloned().collect();
    unspent.sort_by(|a, b| b.amount.cmp(&a.amount));
    let need = amount as u128 + fee as u128;
    let mut chosen = Vec::new();
    let mut sum: u128 = 0;
    for o in unspent {
        if sum >= need || chosen.len() == tr::MAX_INPUTS {
            break;
        }
        sum += o.amount as u128;
        chosen.push(o);
    }
    if sum < need {
        die(format!("not enough unspent PQ outputs: have {sum}, need {need}"));
    }
    let leaves: Vec<[u8; 32]> = w.leaves.iter().map(|l| h32(l)).collect();
    let pq_root = tr::merkle_root(&leaves);
    let inputs: Vec<SpentOutput> = chosen
        .iter()
        .map(|o| SpentOutput {
            spend_key: keys.k,
            rho: h32(&o.rho),
            amount: o.amount,
            randomness: h32(&o.randomness),
            leaf_index: o.index,
            merkle_path: tr::merkle_path(&leaves, o.index),
        })
        .collect();
    let mut outs: Vec<(NewOutput, Vec<u8>)> = Vec::new();
    for (apk, ek, a) in [(to_apk, to_ek.clone(), amount), (keys.apk, keys.ek.clone(), (sum - need) as u64)] {
        if a == 0 && apk == keys.apk && !outs.is_empty() {
            continue;
        }
        let (rho, r) = (random32(), random32());
        outs.push((NewOutput { owner_commitment: tr::owner_commitment(&apk, &rho), amount: a, randomness: r }, encrypt_note(&ek, &rho, a, &r)));
    }
    if random32()[0] & 1 == 1 {
        outs.reverse();
    }
    let notes: Vec<Vec<u8>> = outs.iter().map(|(_, n)| n.clone()).collect();
    let t = Transfer { pq_root, inputs, outputs: outs.into_iter().map(|(o, _)| o).collect(), fee, notes_hash: tr::notes_hash(&notes) };
    let (proof, public, stats) = pq_zk_tools::prove(&GuestInput::Transfer(t), mode).unwrap_or_else(|e| die(e));
    let GuestPublic::Transfer(public) = public else { die("not a transfer proof") };
    let request = json!({"proof": hex::encode(&proof), "notes": notes.iter().map(hex::encode).collect::<Vec<_>>()});
    if let Some(path) = save {
        std::fs::write(path, json!({"jsonrpc": "2.0", "id": 0, "method": "pq_submit_transfer", "params": request}).to_string())
            .unwrap_or_else(|e| die(e));
    }
    if no_submit {
        println!("saved: transfer, {} in, {} out, amount {amount}, fee {fee}", public.key_images.len(), public.outputs.len());
        stats.print(mode);
        return;
    }
    let r = rpc(daemon, "pq_submit_transfer", request).unwrap_or_else(|e| die(e));
    if !r["accepted"].as_bool().unwrap_or(false) {
        die(format!("transfer refused: {}", r["reason"].as_str().unwrap_or("")));
    }
    println!("transfer: {} in, {} out, amount {amount}, fee {fee}", public.key_images.len(), public.outputs.len());
    stats.print(mode);
    println!("daemon_verify_ms: {}", r["verify_ms"]);
    println!("notes_bytes: {}", notes.iter().map(Vec::len).sum::<usize>());
    refresh(w, keys, daemon);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        die("usage: pq-wallet <wallet file> new|address|refresh|balance|migrate|transfer ... (see the source header)");
    }
    let (path, command) = (&args[1], args[2].as_str());
    let daemon = opt(&args, "--daemon").unwrap_or("http://127.0.0.1:28081").to_string();
    let mode = opt(&args, "--mode").unwrap_or("compressed").to_string();
    if command == "new" {
        if std::path::Path::new(path).exists() {
            die(format!("{path} exists"));
        }
        let master = match opt(&args, "--seed-derived") {
            Some(h) => keccak(&[b"pq_master", &hex::decode(h).unwrap_or_else(|_| die("--seed-derived must be hex"))]),
            None => random32(),
        };
        save(path, &WalletFile { master: hex::encode(master), ..Default::default() });
        println!("address: {}", address(&keys(&master)));
        return;
    }
    let mut w = load(path);
    let keys = keys(&h32(&w.master));
    match command {
        "address" => println!("address: {}", address(&keys)),
        "refresh" | "balance" => {
            refresh(&mut w, &keys, &daemon);
            let (b, n) = balance(&w);
            println!("balance: {b}");
            println!("unspent_outputs: {n}");
            println!("pq_outputs_scanned: {}", w.leaves.len());
        }
        "migrate" => migrate(&mut w, &keys, &daemon, &mode, &args),
        "transfer" => {
            let to = args.get(3).unwrap_or_else(|| die("transfer <PQ address> <amount>"));
            let amount: u64 = args.get(4).and_then(|a| a.parse().ok()).unwrap_or_else(|| die("transfer <PQ address> <amount>"));
            let fee: u64 = opt(&args, "--fee").and_then(|f| f.parse().ok()).unwrap_or(0);
            let mode = opt(&args, "--transfer-mode").unwrap_or("dedicated");
            transfer(&mut w, &keys, &daemon, mode, to, amount, fee, opt(&args, "--save-request"), args.iter().any(|a| a == "--no-submit"));
        }
        other => die(format!("unknown command {other}")),
    }
    save(path, &w);
}
