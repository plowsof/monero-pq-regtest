//! The wallet side of the PQ payment protocol, laid out as in tevador's Jamtis draft (jamtis-pq.md): its key
//! tiers, its address (header, 120-bit checksum, address tag first for a visual prefix, base62), encrypted address
//! index and payment ID, view tags for a filter-assist server, self-send change and one key exchange per transaction.
//!
//! Where it differs, and why:
//! - The key exchange is X-Wing (ML-KEM-768 + X25519, the draft-connolly-cfrg-xwing-kem combiner) instead of
//!   Curve25519 + CSIDH. ML-KEM is a NIST standard and fast (Jamtis measured about 250 ms of CSIDH per output whose
//!   view tag matches); X25519 still gives the classical view tags, as in Jamtis. The keys come from the Jamtis-style
//!   tree below, not from X-Wing's own seed expansion.
//! - A KEM key cannot be rerandomized, so every address of a wallet has the same keys: addresses differ only in their
//!   encrypted index and can be linked. tevador's stage-3 sketch (research-lab #167) has the same limit ("unlinkable
//!   subaddresses not possible"). Janus protection, which keeps unlinkable addresses apart, has nothing to protect
//!   here.
//! - The header is "xmrq" (q: this post-quantum version, so a Jamtis wallet refuses it) and the network character.
//!   The payload holds a 1,184-byte ML-KEM key, so an address is about 1,750 characters.
//!
//! Keys, from the master secret sm (H is Keccak-256 with the label in front):
//!
//! | key | from | can |
//! |---|---|---|
//! | kps, prove-spend | sm | spend (Master tier) |
//! | svb, view-balance | sm | see everything the wallet receives, change included (ViewAll tier) |
//! | kgi, generate-image | svb | make key images (so ViewAll also sees spends) |
//! | self key | svb | find change and migrations |
//! | svr, view-received | svb | see payments received, not change (ViewReceived tier) |
//! | ML-KEM-768 key (seeds d, z) | svr | open the notes of payments received |
//! | dfa, filter-assist (X25519) | svr | check view tags: flags the wallet's outputs and about 1 in 2^24 others, sees no amounts (FilterAssist tier) |
//! | sga, generate-address | svr | make addresses (AddrGen tier, with the public keys) |
//! | sct, cipher-tag | sga | encrypt and decrypt address indexes |
//!
//! A transfer's notes: the first output's note is `ct_M (1,088) || ct_X (32) || header (35) || view tag (3) ||
//! amount (8)`, every other output's `view tag (3) || amount (8)`. The header is the paid address's tag (19) and a
//! payment ID (16), encrypted under the shared secret. For output i with secret s (the X-Wing shared secret for the
//! recipient, the self key for change): base = H("pq_out" || s || ct || i), rho = H("pq_rho" || base),
//! r = H("pq_r" || base), amount pad = H("pq_amount" || base)[..8]. The view tag of a recipient output is
//! H("jamtis_pq view tag" || X25519 secret || ct_X || i)[..3]; of change, H("jamtis_pq self view tag" || self key ||
//! ct || i)[..3]. The commitment check stands in for a MAC; the proof binds the notes' hash, so a relay cannot
//! change them.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed, B32};
use pq_relation::keccak;
use pq_relation::transfer as tr;
use sha3::{Digest, Sha3_256};

pub const CT_M: usize = 1088;
pub const CT_X: usize = 32;
pub const CT_LEN: usize = CT_M + CT_X;
pub const EK_M: usize = 1184;
pub const TAG_LEN: usize = 19;
pub const PID_LEN: usize = 16;
pub const HEADER_LEN: usize = TAG_LEN + PID_LEN;
pub const VIEW_TAG: usize = 3;
pub const OUT_LEN: usize = VIEW_TAG + 8;
pub const FIRST_LEN: usize = CT_LEN + HEADER_LEN + OUT_LEN;
const XWING_LABEL: &[u8] = b"\\.//^\\";

fn h(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut all: Vec<&[u8]> = vec![label.as_bytes()];
    all.extend_from_slice(parts);
    keccak(&all)
}

/// The ViewReceived tier and the keys below it.
#[derive(Clone)]
pub struct ViewReceived {
    pub svr: [u8; 32],
    pub dk: DecapsulationKey,
    pub dfa: [u8; 32],
    pub dfa_pub: [u8; 32],
    pub sga: [u8; 32],
    pub apk: [u8; 32],
}

/// Every key of a wallet.
#[derive(Clone)]
pub struct Keys {
    pub kps: [u8; 32],
    pub svb: [u8; 32],
    pub kgi: [u8; 32],
    pub self_key: [u8; 32],
    pub view: ViewReceived,
}

/// The address key in the owner commitment: H(kps, kgi). Key images are H(kgi, leaf index).
pub fn owner_key(kps: &[u8; 32], kgi: &[u8; 32]) -> [u8; 32] {
    tr::apk(kps, kgi)
}

/// The ViewAll tier: everything the wallet receives, change included, and which outputs are spent; it cannot spend.
#[derive(Clone)]
pub struct ViewAll {
    pub svb: [u8; 32],
    pub kgi: [u8; 32],
    pub self_key: [u8; 32],
    pub view: ViewReceived,
}

impl ViewAll {
    /// From the view-balance secret and the wallet's address key (public: every address carries it).
    pub fn from_secret(svb: &[u8; 32], apk: [u8; 32]) -> Self {
        let svr = h("jamtis_pq view received secret", &[svb]);
        ViewAll {
            svb: *svb,
            kgi: h("jamtis_pq generate image key", &[svb]),
            self_key: h("jamtis_pq self send key", &[svb]),
            view: ViewReceived::from_secret(&svr, apk),
        }
    }
    pub fn key_image(&self, leaf_index: u64) -> [u8; 32] {
        tr::key_image(&self.kgi, leaf_index)
    }
}

impl Keys {
    pub fn from_master(sm: &[u8; 32]) -> Self {
        let kps = h("jamtis_pq prove spend key", &[sm]);
        let svb = h("jamtis_pq view balance secret", &[sm]);
        let kgi = h("jamtis_pq generate image key", &[&svb]);
        let v = ViewAll::from_secret(&svb, owner_key(&kps, &kgi));
        Keys { kps, svb, kgi: v.kgi, self_key: v.self_key, view: v.view }
    }
    pub fn view_all(&self) -> ViewAll {
        ViewAll { svb: self.svb, kgi: self.kgi, self_key: self.self_key, view: self.view.clone() }
    }
    /// A key image of the wallet: what the ViewAll tier (svb, so kgi) compares with the chain's to see spends.
    pub fn key_image(&self, leaf_index: u64) -> [u8; 32] {
        tr::key_image(&self.kgi, leaf_index)
    }
}

impl ViewReceived {
    pub fn from_secret(svr: &[u8; 32], apk: [u8; 32]) -> Self {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&h("jamtis_pq unlock received d", &[svr]));
        seed[32..].copy_from_slice(&h("jamtis_pq unlock received z", &[svr]));
        let dfa = h("jamtis_pq filter assist key", &[svr]);
        ViewReceived {
            svr: *svr,
            dk: DecapsulationKey::from_seed(Seed::from(seed)),
            dfa,
            dfa_pub: MontgomeryPoint::mul_base_clamped(dfa).to_bytes(),
            sga: h("jamtis_pq generate address secret", &[svr]),
            apk,
        }
    }
    pub fn public(&self) -> PublicKeys {
        PublicKeys {
            apk: self.apk,
            dfa_pub: self.dfa_pub,
            ek: self.dk.encapsulation_key().to_bytes().to_vec(),
        }
    }
    pub fn address_gen(&self) -> AddrGen {
        AddrGen { sga: self.sga, keys: self.public() }
    }
}

/// The keys every address of the wallet carries.
#[derive(Clone, PartialEq, Debug)]
pub struct PublicKeys {
    pub apk: [u8; 32],
    pub dfa_pub: [u8; 32],
    pub ek: Vec<u8>,
}

// --- address index: a 4-round Feistel cipher on 16 bytes under sct, and the 3-byte address view tag ---

fn sct(sga: &[u8; 32]) -> [u8; 32] {
    h("jamtis_pq cipher tag secret", &[sga])
}

fn feistel(key: &[u8; 32], block: [u8; 16], decrypt: bool) -> [u8; 16] {
    let (mut l, mut r): ([u8; 8], [u8; 8]) = (block[..8].try_into().unwrap(), block[8..].try_into().unwrap());
    let rounds: Vec<u8> = if decrypt { (0..4).rev().collect() } else { (0..4).collect() };
    for round in rounds {
        if decrypt {
            let f = h("jamtis_pq tag round", &[key, &[round], &l]);
            let nr = l;
            for i in 0..8 {
                l[i] = r[i] ^ f[i];
            }
            r = nr;
        } else {
            let f = h("jamtis_pq tag round", &[key, &[round], &r]);
            let nl = r;
            for i in 0..8 {
                r[i] = l[i] ^ f[i];
            }
            l = nl;
        }
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&l);
    out[8..].copy_from_slice(&r);
    out
}

fn address_view_tag(sga: &[u8; 32], jp: &[u8; 16]) -> [u8; 3] {
    h("jamtis_pq address view tag", &[sga, jp])[..3].try_into().unwrap()
}

/// The AddrGen tier: makes addresses, opens nothing.
#[derive(Clone)]
pub struct AddrGen {
    pub sga: [u8; 32],
    pub keys: PublicKeys,
}

impl AddrGen {
    /// The address tag of index j: (j' = Enc(sct, j || 0^8), address view tag).
    pub fn tag(&self, j: u64) -> [u8; TAG_LEN] {
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&j.to_le_bytes());
        let jp = feistel(&sct(&self.sga), block, false);
        let mut t = [0u8; TAG_LEN];
        t[..16].copy_from_slice(&jp);
        t[16..].copy_from_slice(&address_view_tag(&self.sga, &jp));
        t
    }
    pub fn address(&self, j: u64, network: Network) -> String {
        encode_address(&Address { tag: self.tag(j), keys: self.keys.clone() }, network)
    }
}

/// The index of an address tag, if the tag is one of this wallet's.
pub fn open_tag(sga: &[u8; 32], t: &[u8; TAG_LEN]) -> Option<u64> {
    let jp: [u8; 16] = t[..16].try_into().unwrap();
    if address_view_tag(sga, &jp) != t[16..] {
        return None;
    }
    let block = feistel(&sct(sga), jp, true);
    (block[8..] == [0u8; 8]).then(|| u64::from_le_bytes(block[..8].try_into().unwrap()))
}

// --- address encoding: header, 120-bit checksum (base32), payload (base62) ---

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Network {
    Main,
    Stage,
    Test,
}

impl Network {
    fn char(self) -> char {
        match self {
            Network::Main => 'm',
            Network::Stage => 's',
            Network::Test => 't',
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Address {
    pub tag: [u8; TAG_LEN],
    pub keys: PublicKeys,
}

const B32: &[u8] = b"xmrbase32cdfghijknpqtuwy01456789";
const B62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const PAYLOAD_LEN: usize = TAG_LEN + 32 + 32 + EK_M;

fn base62(data: &[u8]) -> String {
    // 8 bytes to 11 characters (62^11 > 2^64); a last short block to the fewest characters that hold it
    let mut out = String::new();
    for block in data.chunks(8) {
        let mut n: u128 = 0;
        for &b in block {
            n = (n << 8) | b as u128;
        }
        let width = (block.len() * 8) as f64 / 62f64.log2();
        let width = width.ceil() as usize;
        let mut chars = vec![B62[0]; width];
        for c in chars.iter_mut().rev() {
            *c = B62[(n % 62) as usize];
            n /= 62;
        }
        out.push_str(std::str::from_utf8(&chars).unwrap());
    }
    out
}

fn unbase62(s: &str, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut rest = s.as_bytes();
    while out.len() < len {
        let n_bytes = (len - out.len()).min(8);
        let width = ((n_bytes * 8) as f64 / 62f64.log2()).ceil() as usize;
        if rest.len() < width {
            return None;
        }
        let mut n: u128 = 0;
        for &c in &rest[..width] {
            n = n * 62 + B62.iter().position(|&x| x == c)? as u128;
        }
        if n >> (8 * n_bytes) != 0 {
            return None;
        }
        for i in (0..n_bytes).rev() {
            out.push((n >> (8 * i)) as u8);
        }
        rest = &rest[width..];
    }
    rest.is_empty().then_some(out)
}

fn checksum(header: &str, payload: &[u8]) -> String {
    let c = h("jamtis_pq address checksum", &[header.as_bytes(), payload]);
    // 120 bits as 24 base32 characters
    let mut n: u128 = 0;
    for &b in &c[..15] {
        n = (n << 8) | b as u128;
    }
    (0..24).rev().map(|i| B32[((n >> (5 * i)) & 31) as usize] as char).collect()
}

pub fn encode_address(a: &Address, network: Network) -> String {
    let header = format!("xmrq{}", network.char());
    let mut payload = Vec::with_capacity(PAYLOAD_LEN);
    payload.extend_from_slice(&a.tag);
    payload.extend_from_slice(&a.keys.apk);
    payload.extend_from_slice(&a.keys.dfa_pub);
    payload.extend_from_slice(&a.keys.ek);
    format!("{header}{}{}", checksum(&header, &payload), base62(&payload))
}

pub fn decode_address(s: &str) -> Result<(Address, Network), String> {
    if !s.is_ascii() || s.len() < 29 || !s.starts_with("xmrq") {
        return Err("not a PQ address (it starts with xmrq)".into());
    }
    let network = match s.as_bytes()[4] {
        b'm' => Network::Main,
        b's' => Network::Stage,
        b't' => Network::Test,
        _ => return Err("unknown network in the address".into()),
    };
    let payload = unbase62(&s[29..], PAYLOAD_LEN).ok_or("bad address payload")?;
    if checksum(&s[..5], &payload) != s[5..29] {
        return Err("wrong address checksum (a typo?)".into());
    }
    let keys = PublicKeys {
        apk: payload[TAG_LEN..TAG_LEN + 32].try_into().unwrap(),
        dfa_pub: payload[TAG_LEN + 32..TAG_LEN + 64].try_into().unwrap(),
        ek: payload[TAG_LEN + 64..].to_vec(),
    };
    Ok((Address { tag: payload[..TAG_LEN].try_into().unwrap(), keys }, network))
}

// --- notes ---

/// Who an output is for, in the order the outputs are written.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum To {
    Recipient,
    Payer,
}

/// An output's secrets, from which its owner and amount commitments are made.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Opened {
    pub rho: [u8; 32],
    pub amount: u64,
    pub randomness: [u8; 32],
}

/// What the recipient learns besides the outputs: the paid address's index and the payment ID.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Received {
    pub address_index: u64,
    pub payment_id: [u8; PID_LEN],
}

fn derive(s: &[u8; 32], ct: &[u8], i: usize) -> ([u8; 32], [u8; 32], [u8; 8]) {
    let b = keccak(&[b"pq_out", s, ct, &(i as u32).to_le_bytes()]);
    (keccak(&[b"pq_rho", &b]), keccak(&[b"pq_r", &b]), keccak(&[b"pq_amount", &b])[..8].try_into().unwrap())
}

fn view_tag(x: &[u8; 32], ct_x: &[u8], i: usize) -> [u8; 3] {
    h("jamtis_pq view tag", &[x, ct_x, &(i as u32).to_le_bytes()])[..3].try_into().unwrap()
}

fn self_view_tag(self_key: &[u8; 32], ct: &[u8], i: usize) -> [u8; 3] {
    h("jamtis_pq self view tag", &[self_key, ct, &(i as u32).to_le_bytes()])[..3].try_into().unwrap()
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8], pk_x: &[u8; 32]) -> [u8; 32] {
    let mut d = Sha3_256::new();
    d.update(ss_m);
    d.update(ss_x);
    d.update(ct_x);
    d.update(pk_x);
    d.update(XWING_LABEL);
    d.finalize().into()
}

fn xor_into(data: &mut [u8], pad: &[u8]) {
    for (d, p) in data.iter_mut().zip(pad) {
        *d ^= p;
    }
}

fn header_pad(ss: &[u8; 32], ct: &[u8]) -> Vec<u8> {
    let a = h("jamtis_pq header pad 0", &[ss, ct]);
    let b = h("jamtis_pq header pad 1", &[ss, ct]);
    [a.as_slice(), &b[..HEADER_LEN - 32]].concat()
}

/// The notes of a transfer and each output's secrets, for outputs `outs` (who it is for, amount) in their final
/// order, paid to address `to` with payment ID `pid`. `self_key` is the payer's; `coins` 64 fresh random bytes.
pub fn make(to: &Address, self_key: &[u8; 32], outs: &[(To, u64)], pid: [u8; PID_LEN], coins: [u8; 64]) -> Result<(Vec<Vec<u8>>, Vec<Opened>), String> {
    if outs.is_empty() {
        return Err("a transfer has at least one output".into());
    }
    let key: ml_kem::Key<EncapsulationKey> = to.keys.ek.as_slice().try_into().map_err(|_| "bad ML-KEM key")?;
    let ek = EncapsulationKey::new(&key).map_err(|_| "bad ML-KEM key")?;
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&B32::from(<[u8; 32]>::try_from(&coins[..32]).unwrap()));
    let e: [u8; 32] = coins[32..].try_into().unwrap();
    let ct_x = MontgomeryPoint::mul_base_clamped(e).to_bytes();
    let ss_x = MontgomeryPoint(to.keys.dfa_pub).mul_clamped(e).to_bytes();
    let ss = combine(ss_m.as_slice(), &ss_x, &ct_x, &to.keys.dfa_pub);
    let ct = [ct_m.as_slice(), &ct_x].concat();
    let mut header = [0u8; HEADER_LEN];
    header[..TAG_LEN].copy_from_slice(&to.tag);
    header[TAG_LEN..].copy_from_slice(&pid);
    xor_into(&mut header, &header_pad(&ss, &ct));
    let (mut notes, mut opened) = (Vec::new(), Vec::new());
    for (i, &(who, amount)) in outs.iter().enumerate() {
        let (s, vt) = match who {
            To::Recipient => (&ss, view_tag(&ss_x, &ct_x, i)),
            To::Payer => (self_key, self_view_tag(self_key, &ct, i)),
        };
        let (rho, randomness, pad) = derive(s, &ct, i);
        let mut note = if i == 0 { [ct.as_slice(), &header].concat() } else { Vec::new() };
        note.extend_from_slice(&vt);
        let mut a = amount.to_le_bytes();
        xor_into(&mut a, &pad);
        note.extend_from_slice(&a);
        notes.push(note);
        opened.push(Opened { rho, amount, randomness });
    }
    Ok((notes, opened))
}

/// Does this note start a transfer (it carries the ciphertext)?
pub fn starts_transfer(note: &[u8]) -> bool {
    note.len() == FIRST_LEN
}

fn well_formed(notes: &[&[u8]]) -> bool {
    !notes.is_empty() && starts_transfer(notes[0]) && notes[1..].iter().all(|n| n.len() == OUT_LEN)
}

fn tag_of(note: &[u8]) -> &[u8] {
    &note[note.len() - OUT_LEN..note.len() - 8]
}

/// The FilterAssist tier: which outputs of a transfer may be the wallet's payments received (about 1 in 2^24 false
/// positives an output). It learns no amounts and cannot open anything.
pub fn filter(dfa: &[u8; 32], notes: &[&[u8]]) -> Vec<usize> {
    filter_with_secret(dfa, notes).1
}

fn filter_with_secret(dfa: &[u8; 32], notes: &[&[u8]]) -> ([u8; 32], Vec<usize>) {
    if !well_formed(notes) {
        return ([0; 32], Vec::new());
    }
    let ct_x = &notes[0][CT_M..CT_LEN];
    let x = MontgomeryPoint(ct_x.try_into().unwrap()).mul_clamped(*dfa).to_bytes();
    let hits = (0..notes.len()).filter(|&i| view_tag(&x, ct_x, i) == tag_of(notes[i])).collect();
    (x, hits)
}

/// One output of a transfer as the chain shows it: its note and its owner and amount commitments.
pub type Seen<'a> = (&'a [u8], [u8; 32], [u8; 32]);

fn open_at(s: &[u8; 32], ct: &[u8], apk: &[u8; 32], i: usize, o: &Seen) -> Option<Opened> {
    let (rho, randomness, pad) = derive(s, ct, i);
    let mut a: [u8; 8] = o.0[o.0.len() - 8..].try_into().unwrap();
    xor_into(&mut a, &pad);
    let amount = u64::from_le_bytes(a);
    (tr::owner_commitment(apk, &rho) == o.1 && tr::amount_commitment(amount, &randomness) == o.2).then_some(Opened { rho, amount, randomness })
}

/// The ViewReceived tier: the payments received among one transfer's outputs, and the address index and payment ID.
pub fn scan_received(v: &ViewReceived, outs: &[Seen]) -> (Vec<(usize, Opened)>, Option<Received>) {
    let notes: Vec<&[u8]> = outs.iter().map(|o| o.0).collect();
    let (ss_x, candidates) = filter_with_secret(&v.dfa, &notes);
    if candidates.is_empty() {
        return (Vec::new(), None);
    }
    let first = notes[0];
    let (ct, ct_x) = (&first[..CT_LEN], &first[CT_M..CT_LEN]);
    let Ok(ct_m) = Ciphertext::try_from(&first[..CT_M]) else { return (Vec::new(), None) };
    let ss_m = v.dk.decapsulate(&ct_m);
    let ss = combine(ss_m.as_slice(), &ss_x, ct_x, &v.dfa_pub);
    let found: Vec<(usize, Opened)> = candidates.into_iter().filter_map(|i| open_at(&ss, ct, &v.apk, i, &outs[i]).map(|o| (i, o))).collect();
    if found.is_empty() {
        return (found, None);
    }
    let mut header: [u8; HEADER_LEN] = first[CT_LEN..CT_LEN + HEADER_LEN].try_into().unwrap();
    xor_into(&mut header, &header_pad(&ss, ct));
    let tag: [u8; TAG_LEN] = header[..TAG_LEN].try_into().unwrap();
    let received = open_tag(&v.sga, &tag).map(|address_index| Received { address_index, payment_id: header[TAG_LEN..].try_into().unwrap() });
    (found, received)
}

/// The ViewAll tier adds the change: the wallet's own outputs among one transfer's outputs.
pub fn scan_change(self_key: &[u8; 32], apk: &[u8; 32], outs: &[Seen]) -> Vec<(usize, Opened)> {
    let notes: Vec<&[u8]> = outs.iter().map(|o| o.0).collect();
    if !well_formed(&notes) {
        return Vec::new();
    }
    let ct = &notes[0][..CT_LEN];
    (0..outs.len())
        .filter(|&i| self_view_tag(self_key, ct, i) == tag_of(notes[i]))
        .filter_map(|i| open_at(self_key, ct, apk, i, &outs[i]).map(|o| (i, o)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(notes: &[Vec<u8>], opened: &[Opened], apks: &[[u8; 32]]) -> Vec<(Vec<u8>, [u8; 32], [u8; 32])> {
        notes
            .iter()
            .zip(opened)
            .zip(apks)
            .map(|((n, o), apk)| (n.clone(), tr::owner_commitment(apk, &o.rho), tr::amount_commitment(o.amount, &o.randomness)))
            .collect()
    }

    fn seen(c: &[(Vec<u8>, [u8; 32], [u8; 32])]) -> Vec<Seen<'_>> {
        c.iter().map(|(n, a, b)| (n.as_slice(), *a, *b)).collect()
    }

    fn pay(from: &Keys, to: &Keys, j: u64) -> (Vec<(Vec<u8>, [u8; 32], [u8; 32])>, Vec<Opened>) {
        let addr = decode_address(&to.view.address_gen().address(j, Network::Main)).unwrap().0;
        let (notes, opened) = make(&addr, &from.self_key, &[(To::Payer, 7), (To::Recipient, 40)], [5; 16], [9; 64]).unwrap();
        (chain(&notes, &opened, &[from.view.apk, to.view.apk]), opened)
    }

    #[test]
    fn address_round_trip_and_checksum() {
        let k = Keys::from_master(&[1; 32]);
        let s = k.view.address_gen().address(42, Network::Main);
        assert!(s.starts_with("xmrqm"));
        let (a, n) = decode_address(&s).unwrap();
        assert_eq!(n, Network::Main);
        assert_eq!(a.keys, k.view.public());
        assert_eq!(open_tag(&k.view.sga, &a.tag), Some(42));
        // one character changed in the payload or the checksum is caught
        for pos in [6, 40, s.len() - 1] {
            let mut b = s.clone().into_bytes();
            b[pos] = if b[pos] == b'A' { b'B' } else { b'A' };
            assert!(decode_address(std::str::from_utf8(&b).unwrap()).is_err(), "position {pos}");
        }
        // addresses of one wallet differ from the first characters on (visual prefix)
        let s2 = k.view.address_gen().address(43, Network::Main);
        assert_ne!(s[5..30], s2[5..30]);
        // another wallet's sga does not open the tag
        assert_eq!(open_tag(&Keys::from_master(&[2; 32]).view.sga, &a.tag), None);
    }

    #[test]
    fn tiers_see_what_they_should() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, opened) = pay(&alice, &bob, 7);
        let s = seen(&c);
        // Bob's ViewReceived finds the payment, the index he gave out and the payment ID
        let (found, r) = scan_received(&bob.view, &s);
        assert_eq!(found, vec![(1, opened[1])]);
        assert_eq!(r, Some(Received { address_index: 7, payment_id: [5; 16] }));
        // Bob's FilterAssist flags it without seeing the amount
        assert!(filter(&bob.view.dfa, &s.iter().map(|o| o.0).collect::<Vec<_>>()).contains(&1));
        // Alice's ViewReceived does not see her change; her ViewAll (self key) does
        assert!(scan_received(&alice.view, &s).0.is_empty());
        assert_eq!(scan_change(&alice.self_key, &alice.view.apk, &s), vec![(0, opened[0])]);
        // a ViewAll tier from svb alone (and the public address key) sees the change and the key images to spot spends
        let va = ViewAll::from_secret(&alice.svb, alice.view.apk);
        assert_eq!(scan_change(&va.self_key, &va.view.apk, &s), vec![(0, opened[0])]);
        assert_eq!(va.key_image(5), alice.key_image(5));
        // nobody else sees anything
        let carol = Keys::from_master(&[3; 32]);
        assert!(scan_received(&carol.view, &s).0.is_empty());
        assert!(scan_change(&carol.self_key, &carol.view.apk, &s).is_empty());
    }

    #[test]
    fn changed_notes_are_not_accepted() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        // the ML-KEM ciphertext, the X25519 one, Bob's view tag, Bob's amount
        for (out, pos) in [(0, 5), (0, CT_M + 3), (1, 0), (1, OUT_LEN - 1)] {
            let (mut c, _) = pay(&alice, &bob, 0);
            c[out].0[pos] ^= 1;
            assert!(scan_received(&bob.view, &seen(&c)).0.is_empty(), "output {out} byte {pos}");
        }
    }

    #[test]
    fn sizes() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, _) = pay(&alice, &bob, 0);
        assert_eq!(c[0].0.len(), 1166);
        assert_eq!(c[1].0.len(), 11);
        let s = bob.view.address_gen().address(0, Network::Main);
        assert!(s.len() > 1700 && s.len() < 1800, "{}", s.len());
    }
}
