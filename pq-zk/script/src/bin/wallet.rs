//! pq-wallet: the post-quantum wallet of the proof of concept. Regtest only; the wallet file is not encrypted.
//!
//!   pq-wallet <file> new [--seed-derived HEX]   new wallet; from a legacy seed's seed_derived_bytes, or random
//!   pq-wallet <file> address [--index J]        an address of the wallet; J is a UUID or a number, name:TEXT (a
//!                                                named address), random, or account:N (a random address of
//!                                                account N); default: the default address (Nil UUID)
//!   pq-wallet <file> refresh | balance          scan the PQ outputs of the daemon
//!   pq-wallet <file> split [--wallet-rpc URL] [--account N] [--dry-run]
//!                                                before migrating: today's wallet, open in monero-wallet-rpc, pays
//!                                                itself its balance in round amounts (1, 2 or 5 times a power of
//!                                                ten); --dry-run only shows them
//!   pq-wallet <file> migrate (--words "25 words" | --scheme S --seed-derived HEX | --keys SPEND VIEW
//!                            | --spend-key SPEND VIEW)
//!                            [--only KEY_IMAGE,...] [--batch N | --pieces [--mean-delay SECONDS]]
//!                                                prove (STARK) and submit the migration of every legacy output,
//!                                                N outputs per proof (default and most: 64)
//!                                                --pieces: only the round amounts, each on its own, in a random
//!                                                order and after a random wait (4950 s on average, 12 h at most):
//!                                                nothing in the migrations shows that they are one wallet's
//!   pq-wallet <file> transfer <PQ address> <amount> [--fee N] [--save-request FILE]
//!                                                prove (STARK) and submit a PQ transfer
//!   What migrate and transfer submit waits in the nodes' pool until a block has it.
//!   migrate and transfer: --save-request FILE keeps the request; with --no-submit it is only saved (for
//!   pq-aggregate, which proves many requests as one)
//! Options: --daemon http://127.0.0.1:28081 (the unrestricted RPC port), --mode dedicated|compressed|core (migrations; dedicated: our BLAKE2s STARK, the default),
//! --transfer-mode dedicated|compressed|core (transfers; dedicated: the Plonky3 STARK, zero-knowledge).
//!
//! Keys, addresses and notes: pq_zk_tools::jamtis (laid out as in Jamtis: key tiers, xmrq addresses with encrypted
//! index, X-Wing notes with view tags, mandatory self-send change). A migration pays the wallet itself, so its
//! note is a 40-byte self-note (pq_relation::selfnote) under the self key.

use pq_zk_tools::jamtis::{self as jt, Keys, Network, To};
use pq_zk_tools::pieces;
use pq_relation::transfer::{self as tr, NewOutput, Pq, SpentOutput, Transfer};
use pq_relation::{kdf, keccak, selfnote, GuestInput, GuestPublic, MigrationBatch, MAX_BATCH};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};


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
    /// The index of the address paid (as text: it can be 128 bits).
    #[serde(default)]
    address_index: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct WalletFile {
    master: String,
    leaves: Vec<String>,
    outputs: Vec<Owned>,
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

fn random64() -> u64 {
    u64::from_le_bytes(random32()[..8].try_into().unwrap())
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die(format!("not 32 bytes of hex: {s}")))
}

/// A PQ value (32 bytes) from hex.
fn hpq(s: &str) -> Pq {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die(format!("not 32 bytes of hex: {s}")))
}

fn keys(master: &[u8; 32]) -> Keys {
    Keys::from_master(master)
}

fn address(keys: &Keys, j: u128) -> String {
    keys.view.address_gen().address(j, Network::Main)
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

struct Seen {
    index: u64,
    owner: Pq,
    amount_c: Pq,
    note: Vec<u8>,
    origin: String,
    // the transfer's input context, from its key images
    ctx: [u8; 32],
}

fn keep(w: &mut WalletFile, keys: &Keys, s: Seen, o: jt::Opened, received: Option<u128>) {
    w.outputs.push(Owned {
        index: s.index,
        owner_commitment: hex::encode(s.owner),
        amount_commitment: hex::encode(s.amount_c),
        rho: hex::encode(o.rho),
        amount: o.amount,
        randomness: hex::encode(o.randomness),
        key_image: hex::encode(keys.key_image(&tr::pq_leaf(&s.owner, &s.amount_c))),
        spent: false,
        origin: s.origin,
        address_index: received.map(jt::index::to_uuid),
    });
}

/// The wallet's outputs among one transfer's outputs: payments received, then change.
fn take_group(w: &mut WalletFile, keys: &Keys, group: &mut Vec<Seen>) {
    let outs: Vec<jt::Seen> = group.iter().map(|s| (s.note.as_slice(), s.owner, s.amount_c)).collect();
    let Some(ctx) = group.first().map(|s| s.ctx) else { return };
    let (received, info) = jt::scan_received(&keys.view, &ctx, &outs);
    let change = jt::scan_change(&keys.self_key, &keys.view.apk, &ctx, &outs);
    let mut group: Vec<Option<Seen>> = std::mem::take(group).into_iter().map(Some).collect();
    for (i, o) in received {
        if let Some(s) = group[i].take() {
            keep(w, keys, s, o, info);
        }
    }
    for (i, o) in change {
        if let Some(s) = group[i].take() {
            keep(w, keys, s, o, None);
        }
    }
}

fn refresh(w: &mut WalletFile, keys: &Keys, daemon: &str) {
    scan(w, keys, daemon);
    // another chain can have the same last output and differ before it
    let info = rpc(daemon, "pq_migration_info", json!({})).unwrap_or_else(|e| die(e));
    let leaves: Vec<Pq> = w.leaves.iter().map(|l| hpq(l)).collect();
    if !leaves.is_empty() && info["pq_root"].as_str() != Some(hex::encode(tr::merkle_root(&leaves)).as_str()) {
        w.leaves.clear();
        w.outputs.clear();
        scan(w, keys, daemon);
    }
}

fn scan(w: &mut WalletFile, keys: &Keys, daemon: &str) {
    let first = rpc(daemon, "pq_get_outputs", json!({"start": 0, "count": 1})).unwrap_or_else(|e| die(e));
    let total = first["total"].as_u64().unwrap_or(0);
    // blocks were undone, or it is another chain: scan again from the start
    let mut rescan = (total as usize) < w.leaves.len();
    if !rescan && !w.leaves.is_empty() {
        let o = &rpc(daemon, "pq_get_outputs", json!({"start": w.leaves.len() - 1, "count": 1})).unwrap_or_else(|e| die(e))["outputs"][0];
        let leaf = tr::pq_leaf(&hpq(o["owner_commitment"].as_str().unwrap_or("")), &hpq(o["amount_commitment"].as_str().unwrap_or("")));
        rescan = hex::encode(leaf) != w.leaves[w.leaves.len() - 1];
    }
    if rescan {
        w.leaves.clear();
        w.outputs.clear();
    }
    let mut group: Vec<Seen> = Vec::new();
    while (w.leaves.len() as u64) < total {
        let r = rpc(daemon, "pq_get_outputs", json!({"start": w.leaves.len(), "count": 1000})).unwrap_or_else(|e| die(e));
        let outs = r["outputs"].as_array().cloned().unwrap_or_default();
        if outs.is_empty() {
            break;
        }
        for o in outs {
            let index = o["index"].as_u64().unwrap();
            let owner = hpq(o["owner_commitment"].as_str().unwrap());
            let amount_c = hpq(o["amount_commitment"].as_str().unwrap());
            w.leaves.push(hex::encode(tr::pq_leaf(&owner, &amount_c)));
            let note = hex::decode(o["note"].as_str().unwrap_or("")).unwrap_or_default();
            let origin = o["origin"].as_str().unwrap_or("").to_string();
            let kis = hex::decode(o["input_key_images"].as_str().unwrap_or("")).unwrap_or_default();
            let kis: Vec<Pq> = kis.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
            let ctx = jt::input_context(&kis);
            // a transfer's outputs are consecutive: the first carries the ciphertext, the others 8 bytes each
            if jt::starts_transfer(&note) || note.len() != jt::OUT_LEN || group.is_empty() {
                take_group(w, keys, &mut group);
            }
            if jt::starts_transfer(&note) || (note.len() == jt::OUT_LEN && !group.is_empty()) {
                group.push(Seen { index, owner, amount_c, note, origin, ctx });
            } else if let Some((ki, amount)) = selfnote::open(&keys.self_key, &note) {
                let (rho, r) = (selfnote::rho(&keys.self_key, &ki), selfnote::randomness(&keys.self_key, &ki));
                if tr::owner_commitment(&keys.view.apk, &rho) == owner && tr::amount_commitment(amount, &r) == amount_c {
                    keep(w, keys, Seen { index, owner, amount_c, note, origin, ctx }, jt::Opened { rho, amount, randomness: r }, None);
                }
            }
        }
    }
    take_group(w, keys, &mut group);
    // all of them: a payment that did not get into the chain gives its inputs back
    let key_images: Vec<String> = w.outputs.iter().map(|o| o.key_image.clone()).collect();
    if !key_images.is_empty() {
        let r = rpc(daemon, "pq_key_images_spent", json!({"key_images": key_images})).unwrap_or_else(|e| die(e));
        let spent: Vec<bool> = r["spent"].as_array().map(|a| a.iter().map(|b| b.as_bool().unwrap_or(false)).collect()).unwrap_or_default();
        for (o, s) in w.outputs.iter_mut().zip(spent) {
            o.spent = s;
        }
    }
}

fn balance(w: &WalletFile) -> (u64, usize) {
    let unspent: Vec<&Owned> = w.outputs.iter().filter(|o| !o.spent).collect();
    (unspent.iter().map(|o| o.amount).sum(), unspent.len())
}

/// An address index from the --index text (formats of jt::index).
fn parse_index(t: &str) -> u128 {
    let mut r = [0u8; 16];
    r.copy_from_slice(&random32()[..16]);
    if t == "random" {
        jt::index::random(r)
    } else if let Some(name) = t.strip_prefix("name:") {
        jt::index::named(name).unwrap_or_else(|| die("a name is 1 to 15 printable ASCII characters"))
    } else if let Some(n) = t.strip_prefix("account:") {
        jt::index::accounted(n.parse().unwrap_or_else(|_| die("account:N takes a 32-bit number")), r)
    } else {
        jt::index::from_uuid(t).or_else(|| t.parse().ok()).unwrap_or_else(|| die("--index takes a UUID, a number, name:TEXT, random or account:N"))
    }
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn opt2<'a>(args: &'a [String], name: &str) -> Option<(&'a str, &'a str)> {
    let i = args.iter().position(|a| a == name)?;
    Some((args.get(i + 1)?.as_str(), args.get(i + 2)?.as_str()))
}

fn xmr(amount: u64) -> String {
    let s = format!("{}.{:012}", amount / 1_000_000_000_000, amount % 1_000_000_000_000);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Today's wallet pays itself its balance in round amounts. The amounts are hidden there, so nobody sees the split.
fn split(url: &str, account: u32, dry_run: bool) {
    let balance = rpc(url, "get_balance", json!({"account_index": account})).unwrap_or_else(|e| die(e));
    let address = rpc(url, "get_address", json!({"account_index": account})).unwrap_or_else(|e| die(e))["address"].clone();
    let unlocked = balance["unlocked_balance"].as_u64().unwrap_or(0);
    // the fee is only known once the transactions are made: when it does not fit, split a little less
    let mut amount = unlocked;
    let (list, made) = loop {
        let list = pieces::split(amount);
        if list.is_empty() {
            die(format!("nothing to split: {} XMR unlocked", xmr(unlocked)));
        }
        let destinations: Vec<Value> = list.iter().map(|p| json!({"amount": p, "address": address})).collect();
        let request = json!({"destinations": destinations, "account_index": account, "priority": 0, "do_not_relay": true, "get_tx_metadata": true});
        match rpc(url, "transfer_split", request) {
            Ok(made) => break (list, made),
            Err(e) if e.contains("not enough") => amount = list.iter().sum::<u64>() - pieces::SMALLEST,
            Err(e) => die(e),
        }
    };
    // a payment over several transactions can cut one amount in two: look before sending
    let mut paid: Vec<u64> = made["amounts_by_dest_list"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|t| t["amounts"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_u64())
        .collect();
    paid.sort_by(|a, b| b.cmp(a));
    if paid != list {
        die("today's wallet cannot pay these amounts whole; put its coins together first (sweep_all to itself)");
    }
    let fee: u64 = made["fee_list"].as_array().into_iter().flatten().filter_map(Value::as_u64).sum();
    println!("pieces: {}", list.iter().map(|p| xmr(*p)).collect::<Vec<_>>().join(" "));
    println!("fee: {}", xmr(fee));
    println!("left_behind: {}", xmr(unlocked - list.iter().sum::<u64>() - fee));
    if dry_run {
        return;
    }
    for t in made["tx_metadata_list"].as_array().into_iter().flatten() {
        let sent = rpc(url, "relay_tx", json!({"hex": t})).unwrap_or_else(|e| die(e));
        println!("sent: {}", sent["tx_hash"].as_str().unwrap_or("?"));
    }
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
    // one proof for several outputs would show that they belong together
    let in_pieces = args.iter().any(|a| a == "--pieces");
    if in_pieces && opt(args, "--batch").is_some() {
        die("--pieces migrates one output a proof: leave out --batch");
    }
    let mean_delay = opt(args, "--mean-delay").map(|s| s.parse::<u32>().unwrap_or_else(|_| die("--mean-delay SECONDS")) as f64);
    let mean_delay = mean_delay.unwrap_or(pieces::MEAN_DELAY);
    let batch_size = opt(args, "--batch").map(|b| b.parse::<usize>().unwrap_or_else(|_| die("--batch N")));
    let batch_size = batch_size.unwrap_or(if in_pieces { 1 } else { MAX_BATCH });
    if batch_size == 0 || batch_size > MAX_BATCH {
        die(format!("--batch is 1 to {MAX_BATCH}"));
    }
    let listed = rpc(daemon, "pq_build_witness", params.clone()).unwrap_or_else(|e| die(e));
    let entries = listed["migrations"].as_array().cloned().unwrap_or_default();
    let mut todo = Vec::new();
    for e in &entries {
        let ki = e["key_image"].as_str().unwrap_or("").to_string();
        let amount = e["amount"].as_u64().unwrap_or(0);
        if !e["accepted"].as_bool().unwrap_or(false) {
            println!("skipped {ki}: {}", e["reason"].as_str().unwrap_or(""));
        } else if in_pieces && !pieces::is_piece(amount) {
            println!("skipped {ki}: {} XMR is not a round amount, see split", xmr(amount));
        } else {
            todo.push(ki);
        }
    }
    if in_pieces {
        pieces::shuffle(&mut todo, random64);
    }
    let save = opt(args, "--save-request");
    let no_submit = args.iter().any(|a| a == "--no-submit");
    if no_submit && save.is_none() {
        die("--no-submit needs --save-request FILE");
    }
    let mut done = 0;
    for (n, chunk) in todo.chunks(batch_size).enumerate() {
        // the first one waits too, so that its time does not show when the wallet was started. The proof is made after
        // the wait, against the outputs there are then. Stopped and started again, it goes on with the pieces left.
        if in_pieces && !no_submit {
            let wait = pieces::delay(mean_delay, random64);
            println!("piece {} of {}: in {:.0} s", n + 1, todo.len(), wait);
            std::thread::sleep(std::time::Duration::from_secs_f64(wait));
        }
        // each new output gets its own owner commitment (rho from k and the key image), so they do not look alike
        let mut inputs = Vec::new();
        let mut notes = Vec::new();
        let mut amounts = Vec::new();
        // the turnstile: each migration shows its amount, with the randomness that opens its new commitment
        let mut shown = Vec::new();
        for ki in chunk {
            let ki_bytes = h32(ki);
            let mut p = params.clone();
            p["key_images"] = json!([ki]);
            p["pq_owner_commitment"] = json!(hex::encode(tr::owner_commitment(&keys.view.apk, &selfnote::rho(&keys.self_key, &ki_bytes))));
            let built = rpc(daemon, "pq_build_witness", p).unwrap_or_else(|e| die(e));
            let entry = &built["migrations"][0];
            let witness: Value = serde_json::from_str(entry["witness_json"].as_str().unwrap_or("")).unwrap_or_else(|e| die(e));
            let mut input = pq_zk_tools::input_from_json(&witness).unwrap_or_else(|e| die(e));
            let amount = input.witness.amount;
            input.witness.pq_amount_randomness = selfnote::randomness(&keys.self_key, &ki_bytes);
            input.statement.pq_amount_commitment = tr::amount_commitment(amount, &input.witness.pq_amount_randomness);
            notes.push(selfnote::make(&keys.self_key, &ki_bytes, amount));
            amounts.push(amount);
            shown.push(json!({"amount": amount, "randomness": hex::encode(input.witness.pq_amount_randomness)}));
            inputs.push(input);
        }
        let batch = MigrationBatch { inputs, notes_hash: tr::notes_hash(&notes) };
        let (proof, _, stats) = pq_zk_tools::prove(&GuestInput::MigrationBatch(batch), mode).unwrap_or_else(|e| die(e));
        let notes_hex: Vec<String> = notes.iter().map(hex::encode).collect();
        let request = json!({"proof": hex::encode(&proof), "notes": notes_hex, "amounts": shown});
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
    println!("sent: {done}, waiting for a block");
    refresh(w, keys, daemon);
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn transfer(w: &mut WalletFile, keys: &Keys, daemon: &str, mode: &str, to: &str, amount: u64, fee: u64, save: Option<&str>, no_submit: bool) {
    if no_submit && save.is_none() {
        die("--no-submit needs --save-request FILE");
    }
    refresh(w, keys, daemon);
    let (to, _) = jt::decode_address(to).unwrap_or_else(|e| die(e));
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
    let leaves: Vec<Pq> = w.leaves.iter().map(|l| hpq(l)).collect();
    let pq_root = tr::merkle_root(&leaves);
    let inputs: Vec<SpentOutput> = chosen
        .iter()
        .map(|o| SpentOutput {
            spend_key: keys.kps,
            image_key: keys.kgi,
            rho: hpq(&o.rho),
            amount: o.amount,
            randomness: hpq(&o.randomness),
            leaf_index: o.index,
            merkle_path: tr::merkle_path(&leaves, o.index),
        })
        .collect();
    // the payment and the change (of zero if nothing is left, so no transfer shows it has none), in random order
    let mut plan = vec![(To::Recipient, to.keys.apk, amount), (To::Payer, keys.view.apk, (sum - need) as u64)];
    if random32()[0] & 1 == 1 {
        plan.reverse();
    }
    let who: Vec<(To, u64)> = plan.iter().map(|&(t, _, a)| (t, a)).collect();
    let mut coins = [0u8; 64];
    coins[..32].copy_from_slice(&random32());
    coins[32..].copy_from_slice(&random32());
    let ctx = jt::input_context(&chosen.iter().map(|o| hpq(&o.key_image)).collect::<Vec<_>>());
    let (notes, opened) = jt::make(&to, &keys.self_key, &ctx, &who, coins).unwrap_or_else(|e| die(e));
    let outputs: Vec<NewOutput> = plan
        .iter()
        .zip(&opened)
        .map(|(&(_, apk, _), o)| NewOutput { owner_commitment: tr::owner_commitment(&apk, &o.rho), amount: o.amount, randomness: o.randomness })
        .collect();
    let t = Transfer { pq_root, inputs, outputs, fee, notes_hash: tr::notes_hash(&notes) };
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
        die("usage: pq-wallet <wallet file> new|address|refresh|balance|split|migrate|transfer ... (see the source header)");
    }
    let (path, command) = (&args[1], args[2].as_str());
    let daemon = opt(&args, "--daemon").unwrap_or("http://127.0.0.1:28081").to_string();
    let mode = opt(&args, "--mode").unwrap_or("dedicated").to_string();
    if command == "new" {
        if std::path::Path::new(path).exists() {
            die(format!("{path} exists"));
        }
        let master = match opt(&args, "--seed-derived") {
            Some(h) => keccak(&[b"pq_master", &hex::decode(h).unwrap_or_else(|_| die("--seed-derived must be hex"))]),
            None => random32(),
        };
        save(path, &WalletFile { master: hex::encode(master), ..Default::default() });
        println!("address: {}", address(&keys(&master), 0));
        return;
    }
    let mut w = load(path);
    let keys = keys(&h32(&w.master));
    match command {
        "address" => {
            let j = opt(&args, "--index").map(parse_index).unwrap_or(jt::index::DEFAULT);
            println!("index: {}", jt::index::to_uuid(j));
            println!("address: {}", address(&keys, j));
        }
        "refresh" | "balance" => {
            refresh(&mut w, &keys, &daemon);
            let (b, n) = balance(&w);
            println!("balance: {b}");
            println!("unspent_outputs: {n}");
            println!("pq_outputs_scanned: {}", w.leaves.len());
        }
        "split" => {
            let url = opt(&args, "--wallet-rpc").unwrap_or("http://127.0.0.1:28083");
            let account = opt(&args, "--account").map(|a| a.parse().unwrap_or_else(|_| die("--account N"))).unwrap_or(0);
            split(url, account, args.iter().any(|a| a == "--dry-run"));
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
