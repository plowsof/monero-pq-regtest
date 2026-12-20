//! The wallet side of the PQ payment protocol, laid out as in tevador's Jamtis-383 draft (the addressing protocol
//! MRL chose over Carrot): its key tree and tiers, its hash (Blake2b with personalization "Monero"), its address
//! (header, 128-bit checksum, public keys, encrypted 16-byte address index last, Monero base58; a visual prefix of
//! 30 characters), AES-128 address tags, view tags
//! for a find-received server, mandatory change, and one key exchange per transaction.
//!
//! Where it differs, and why:
//! - Jamtis-383 runs on 383-bit elliptic curves, which a quantum computer breaks. Here the key exchange is X-Wing
//!   (ML-KEM-768 + X25519, the draft-connolly-cfrg-xwing-kem combiner). View tags come from the combined X-Wing
//!   secret, not from X25519 alone, so a quantum attacker who solves X25519 from an address still cannot find that
//!   wallet's outputs. The cost: no separate find-received tier holding only an X25519 key, and every scan
//!   decapsulates (about 30 us more a transaction). The keys come from the tree below, not from X-Wing's own
//!   seed expansion.
//! - A KEM key cannot be rerandomized, so every address of a wallet carries the same keys: addresses differ only in
//!   their encrypted index and can be linked. tevador's stage-3 sketch (research-lab #167) has the same limit
//!   ("unlinkable subaddresses not possible").
//! - Spending is proven in a STARK, so the address key is the BLAKE2s hash H(kps, kgi) (pq_relation), not
//!   Ks = kgi G + Kps, and a key image is H(kgi, leaf): the output, not its place in the tree, so a transaction can spend an output that
//!   is not in the tree yet (chaining). Kps is a hash of kps.
//! - The encrypted address tag is sent once per transaction (one ciphertext has one recipient), not in every enote.
//! - As in Jamtis, each output's secrets and the address tag pad are bound to the input context, a hash of the
//!   transaction's key images. Key images are unique on chain, so a sender cannot make two outputs with the same
//!   leaf, which would share one key image (the burning bug).
//! - The header is "xmrq" (q: this post-quantum version, so a Jamtis wallet refuses it) and the network character.
//!   The payload holds a 1,184-byte ML-KEM key, so an address is 1,765 characters, not 247.
//!
//! Keys, from the master secret sm. H_n is Blake2b with an n-byte output and personalization "Monero", over
//! "JamtisPQ " || label || parts. The keys and values the transfer proof hashes (kps, kgi, rho, the amount blinding,
//! the address key) are 32 bytes, the size of a PQ digest, like the others.
//!
//! | key | from | tier, what it can do |
//! |---|---|---|
//! | kps, prove-spend | sm | Master: spend |
//! | Kps, public prove-spend | kps | public; with svb it makes kgi |
//! | svb, view-balance | sm | ViewAll: everything received, change, and spends |
//! | sgp, generate-image secret | svb | |
//! | kgi, generate-image | sgp, Kps | makes key images, so ViewAll sees spends |
//! | self key | svb | finds change and migrations |
//! | svr, view-received | svb | ViewReceived: payments received, not change |
//! | ML-KEM-768 key (seeds d, z) | svr | opens the notes of payments received |
//! | sfr, find-received secret | svr | |
//! | dfr, find-received (X25519) | sfr | the X25519 half of the X-Wing key |
//! | sga, generate-address | svr | AddrGen: makes addresses, with the public keys |
//! | sct, cipher-tag (16 bytes) | sga | AES-128 key of the address tags |
//!
//! A transfer's notes: the first output's note is `ct_M (1,088) || ct_X (32) || encrypted address tag (16) ||
//! view tag (3) || amount (8)`, every other output's `view tag (3) || amount (8)`. For output i with secret s (the
//! X-Wing shared secret for the recipient, the self key for change): base = H32("output secret" || s || ct || i),
//! rho = H32("rho" || base), r = H32("amount blinding" || base), amount pad = H8("amount" || base). View tag of a
//! recipient output: H3("view tag" || X25519 secret || ct_X || i); of change: H3("self view tag" || self key || ct ||
//! i). The commitment check stands in for a MAC; the proof binds the notes' hash, so a relay cannot change them.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed, B32};
use pq_relation::transfer::{self as tr, Pq};
use sha3::{Digest, Sha3_256};

pub const CT_M: usize = 1088;
pub const CT_X: usize = 32;
pub const CT_LEN: usize = CT_M + CT_X;
pub const EK_M: usize = 1184;
pub const TAG_LEN: usize = 16;
pub const VIEW_TAG: usize = 3;
pub const OUT_LEN: usize = VIEW_TAG + 8;
pub const FIRST_LEN: usize = CT_LEN + TAG_LEN + OUT_LEN;
const XWING_LABEL: &[u8] = b"\\.//^\\";

/// H_n: Blake2b with an n-byte output and personalization "Monero".
fn hn<const N: usize>(label: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut st = blake2b_simd::Params::new().hash_length(N).personal(b"Monero").to_state();
    st.update(b"JamtisPQ ");
    st.update(label.as_bytes());
    for p in parts {
        st.update(p);
    }
    st.finalize().as_bytes().try_into().unwrap()
}

fn h32(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    hn::<32>(label, parts)
}

/// The ViewReceived tier and the keys below it.
#[derive(Clone)]
pub struct ViewReceived {
    pub svr: [u8; 32],
    pub dk: DecapsulationKey,
    pub dfr: [u8; 32],
    pub dfr_pub: [u8; 32],
    pub sga: [u8; 32],
    pub apk: Pq,
}

/// The ViewAll tier: everything the wallet receives, change included, and which outputs are spent; it cannot spend.
#[derive(Clone)]
pub struct ViewAll {
    pub svb: [u8; 32],
    pub kgi: Pq,
    pub self_key: [u8; 32],
    pub view: ViewReceived,
}

/// Every key of a wallet.
#[derive(Clone)]
pub struct Keys {
    pub kps: Pq,
    pub svb: [u8; 32],
    pub kgi: Pq,
    pub self_key: [u8; 32],
    pub view: ViewReceived,
}

/// The address key in the owner commitment: H(kps, kgi), proven in the transfer STARK.
pub fn owner_key(kps: &Pq, kgi: &Pq) -> Pq {
    tr::apk(kps, kgi)
}

/// Kps, the public prove-spend key.
pub fn public_spend_key(kps: &Pq) -> [u8; 32] {
    h32("prove-spend public key", &[kps])
}

fn generate_image_key(svb: &[u8; 32], kps_pub: &[u8; 32]) -> Pq {
    let sgp = h32("generate-image secret", &[svb]);
    hn::<32>("generate-image key", &[&sgp, kps_pub])
}

impl ViewAll {
    /// From the view-balance secret, Kps and the address key (Kps and the address key are public parts of a wallet).
    pub fn from_secret(svb: &[u8; 32], kps_pub: &[u8; 32], apk: Pq) -> Self {
        let svr = h32("view-received secret", &[svb]);
        ViewAll {
            svb: *svb,
            kgi: generate_image_key(svb, kps_pub),
            self_key: h32("self-send key", &[svb]),
            view: ViewReceived::from_secret(&svr, apk),
        }
    }
    pub fn key_image(&self, leaf: &Pq) -> Pq {
        tr::key_image(&self.kgi, leaf)
    }
}

impl Keys {
    pub fn from_master(sm: &[u8; 32]) -> Self {
        let kps = hn::<32>("prove-spend key", &[sm]);
        let svb = h32("view-balance secret", &[sm]);
        let kps_pub = public_spend_key(&kps);
        let apk = owner_key(&kps, &generate_image_key(&svb, &kps_pub));
        let v = ViewAll::from_secret(&svb, &kps_pub, apk);
        Keys { kps, svb, kgi: v.kgi, self_key: v.self_key, view: v.view }
    }
    pub fn view_all(&self) -> ViewAll {
        ViewAll { svb: self.svb, kgi: self.kgi, self_key: self.self_key, view: self.view.clone() }
    }
    /// A key image of the wallet: what the ViewAll tier compares with the chain's to see spends.
    pub fn key_image(&self, leaf: &Pq) -> Pq {
        tr::key_image(&self.kgi, leaf)
    }
}

impl ViewReceived {
    pub fn from_secret(svr: &[u8; 32], apk: Pq) -> Self {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&h32("unlock-received d", &[svr]));
        seed[32..].copy_from_slice(&h32("unlock-received z", &[svr]));
        let sfr = h32("find-received secret", &[svr]);
        let dfr = h32("find-received key", &[&sfr]);
        ViewReceived {
            svr: *svr,
            dk: DecapsulationKey::from_seed(Seed::from(seed)),
            dfr,
            dfr_pub: MontgomeryPoint::mul_base_clamped(dfr).to_bytes(),
            sga: h32("generate-address secret", &[svr]),
            apk,
        }
    }
    pub fn public(&self) -> PublicKeys {
        PublicKeys { apk: self.apk, dfr_pub: self.dfr_pub, ek: self.dk.encapsulation_key().to_bytes().to_vec() }
    }
    pub fn address_gen(&self) -> AddrGen {
        AddrGen { sga: self.sga, keys: self.public() }
    }
}

/// The keys every address of the wallet carries.
#[derive(Clone, PartialEq, Debug)]
pub struct PublicKeys {
    pub apk: Pq,
    pub dfr_pub: [u8; 32],
    pub ek: Vec<u8>,
}

// --- address index: j' = AES-128(sct, j), j a 16-byte index ---

fn sct(sga: &[u8; 32]) -> Aes128 {
    Aes128::new(&hn::<16>("cipher-tag secret", &[sga]).into())
}

/// The AddrGen tier: makes addresses, opens nothing.
#[derive(Clone)]
pub struct AddrGen {
    pub sga: [u8; 32],
    pub keys: PublicKeys,
}

impl AddrGen {
    /// The address tag of index j: j' = BlockEnc(sct, j).
    pub fn tag(&self, j: u128) -> [u8; TAG_LEN] {
        let mut block = j.to_le_bytes().into();
        sct(&self.sga).encrypt_block(&mut block);
        block.into()
    }
    pub fn address(&self, j: u128, network: Network) -> String {
        encode_address(&Address { tag: self.tag(j), keys: self.keys.clone() }, network)
    }
}

/// The index of an address tag: j = BlockDec(sct, j').
pub fn open_tag(sga: &[u8; 32], t: &[u8; TAG_LEN]) -> u128 {
    let mut block = (*t).into();
    sct(sga).decrypt_block(&mut block);
    u128::from_le_bytes(block.into())
}

// --- address encoding: header, 128-bit checksum, payload (keys, then the address tag, as in the 19 December
// Jamtis-383 revision); Monero base58 (8 bytes to 11 characters) ---

/// Characters wallets show of an address: header, checksum and the first 3 of the payload. The checksum covers the
/// address tag, so it differs between addresses of one wallet; the 3 payload characters do not, since every address
/// of a wallet has the same keys.
pub const VISUAL_PREFIX: usize = 30;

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

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
const APK_LEN: usize = 32;
const PAYLOAD_LEN: usize = TAG_LEN + APK_LEN + 32 + EK_M;
const HEADER: usize = 5;
const CHECKSUM_CHARS: usize = 22;

fn base58(data: &[u8]) -> String {
    let mut out = String::new();
    for block in data.chunks(8) {
        let mut n: u128 = 0;
        for &b in block {
            n = (n << 8) | b as u128;
        }
        let mut chars = vec![B58[0]; B58_SIZES[block.len()]];
        for c in chars.iter_mut().rev() {
            *c = B58[(n % 58) as usize];
            n /= 58;
        }
        out.push_str(std::str::from_utf8(&chars).unwrap());
    }
    out
}

fn unbase58(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(11) {
        let n_bytes = B58_SIZES.iter().position(|&w| w == chunk.len())?;
        let mut n: u128 = 0;
        for &c in chunk {
            n = n * 58 + B58.iter().position(|&x| x == c)? as u128;
        }
        if n >> (8 * n_bytes) != 0 {
            return None;
        }
        for i in (0..n_bytes).rev() {
            out.push((n >> (8 * i)) as u8);
        }
    }
    Some(out)
}

/// 128 bits as 22 base58 characters (58^22 > 2^128).
fn checksum(header: &str, payload: &[u8]) -> String {
    let mut n = u128::from_be_bytes(hn::<16>("address checksum", &[header.as_bytes(), payload]));
    let mut chars = [B58[0]; CHECKSUM_CHARS];
    for x in chars.iter_mut().rev() {
        *x = B58[(n % 58) as usize];
        n /= 58;
    }
    String::from_utf8(chars.to_vec()).unwrap()
}

pub fn encode_address(a: &Address, network: Network) -> String {
    let header = format!("xmrq{}", network.char());
    let mut payload = Vec::with_capacity(PAYLOAD_LEN);
    payload.extend_from_slice(&a.keys.apk);
    payload.extend_from_slice(&a.keys.dfr_pub);
    payload.extend_from_slice(&a.keys.ek);
    payload.extend_from_slice(&a.tag);
    format!("{header}{}{}", checksum(&header, &payload), base58(&payload))
}

pub fn decode_address(s: &str) -> Result<(Address, Network), String> {
    if !s.is_ascii() || s.len() < HEADER + CHECKSUM_CHARS || !s.starts_with("xmrq") {
        return Err("not a PQ address (it starts with xmrq)".into());
    }
    let network = match s.as_bytes()[4] {
        b'm' => Network::Main,
        b's' => Network::Stage,
        b't' => Network::Test,
        _ => return Err("unknown network in the address".into()),
    };
    let payload = unbase58(&s[HEADER + CHECKSUM_CHARS..]).filter(|p| p.len() == PAYLOAD_LEN).ok_or("bad address payload")?;
    if checksum(&s[..HEADER], &payload) != s[HEADER..HEADER + CHECKSUM_CHARS] {
        return Err("wrong address checksum (a typo?)".into());
    }
    let keys = PublicKeys {
        apk: payload[..APK_LEN].try_into().unwrap(),
        dfr_pub: payload[APK_LEN..APK_LEN + 32].try_into().unwrap(),
        ek: payload[APK_LEN + 32..PAYLOAD_LEN - TAG_LEN].to_vec(),
    };
    Ok((Address { tag: payload[PAYLOAD_LEN - TAG_LEN..].try_into().unwrap(), keys }, network))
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
    pub rho: Pq,
    pub amount: u64,
    pub randomness: Pq,
}

/// The input context of a transaction: a hash of its key images, in order.
pub fn input_context(key_images: &[Pq]) -> [u8; 32] {
    let all: Vec<u8> = key_images.concat();
    h32("input context", &[&all])
}

fn derive(s: &[u8; 32], ct: &[u8], ctx: &[u8; 32], i: usize) -> (Pq, Pq, [u8; 8]) {
    let b = h32("output secret", &[s, ct, ctx, &(i as u32).to_le_bytes()]);
    (hn::<32>("rho", &[&b]), hn::<32>("amount blinding", &[&b]), hn::<8>("amount", &[&b]))
}

fn view_tag(ss: &[u8; 32], ct: &[u8], i: usize) -> [u8; 3] {
    hn::<3>("view tag", &[ss, ct, &(i as u32).to_le_bytes()])
}

fn self_view_tag(self_key: &[u8; 32], ct: &[u8], i: usize) -> [u8; 3] {
    hn::<3>("self view tag", &[self_key, ct, &(i as u32).to_le_bytes()])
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

fn tag_pad(ss: &[u8; 32], ct: &[u8], ctx: &[u8; 32]) -> [u8; TAG_LEN] {
    hn::<16>("address tag pad", &[ss, ct, ctx])
}

/// The notes of a transfer and each output's secrets, for outputs `outs` (who it is for, amount) in their final
/// order, paid to address `to`. `self_key` is the payer's; `ctx` the transaction's input context; `coins` 64 fresh
/// random bytes. Every transfer pays a
/// recipient and has a change output (of zero if nothing is left), as in Jamtis.
pub fn make(to: &Address, self_key: &[u8; 32], ctx: &[u8; 32], outs: &[(To, u64)], coins: [u8; 64]) -> Result<(Vec<Vec<u8>>, Vec<Opened>), String> {
    if !outs.iter().any(|o| o.0 == To::Payer) || !outs.iter().any(|o| o.0 == To::Recipient) {
        return Err("a transfer pays a recipient and has a change output".into());
    }
    let key: ml_kem::Key<EncapsulationKey> = to.keys.ek.as_slice().try_into().map_err(|_| "bad ML-KEM key")?;
    let ek = EncapsulationKey::new(&key).map_err(|_| "bad ML-KEM key")?;
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&B32::from(<[u8; 32]>::try_from(&coins[..32]).unwrap()));
    let e: [u8; 32] = coins[32..].try_into().unwrap();
    let ct_x = MontgomeryPoint::mul_base_clamped(e).to_bytes();
    let ss_x = MontgomeryPoint(to.keys.dfr_pub).mul_clamped(e).to_bytes();
    if ss_x == [0; 32] {
        return Err("the address's X25519 key is a small-order point".into());
    }
    let ss = combine(ss_m.as_slice(), &ss_x, &ct_x, &to.keys.dfr_pub);
    let ct = [ct_m.as_slice(), &ct_x].concat();
    let mut tag = to.tag;
    xor_into(&mut tag, &tag_pad(&ss, &ct, ctx));
    let (mut notes, mut opened) = (Vec::new(), Vec::new());
    for (i, &(who, amount)) in outs.iter().enumerate() {
        let (s, vt) = match who {
            To::Recipient => (&ss, view_tag(&ss, &ct, i)),
            To::Payer => (self_key, self_view_tag(self_key, &ct, i)),
        };
        let (rho, randomness, pad) = derive(s, &ct, ctx, i);
        let mut note = if i == 0 { [ct.as_slice(), &tag].concat() } else { Vec::new() };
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

/// Which outputs of a transfer may be the wallet's payments received (about 1 in 2^24 false positives an output),
/// and the X-Wing secret they were checked with. The view tags need the whole X-Wing secret, so this decapsulates.
pub fn find_received(v: &ViewReceived, notes: &[&[u8]]) -> Vec<usize> {
    find_with_secret(v, notes).1
}

fn find_with_secret(v: &ViewReceived, notes: &[&[u8]]) -> ([u8; 32], Vec<usize>) {
    if !well_formed(notes) {
        return ([0; 32], Vec::new());
    }
    let (ct, ct_x) = (&notes[0][..CT_LEN], &notes[0][CT_M..CT_LEN]);
    let x = MontgomeryPoint(ct_x.try_into().unwrap()).mul_clamped(v.dfr).to_bytes();
    // A small-order ciphertext gives a zero secret, which anyone can compute: abort, as Jamtis does.
    if x == [0; 32] {
        return ([0; 32], Vec::new());
    }
    let Ok(ct_m) = Ciphertext::try_from(&notes[0][..CT_M]) else { return ([0; 32], Vec::new()) };
    let ss = combine(v.dk.decapsulate(&ct_m).as_slice(), &x, ct_x, &v.dfr_pub);
    let hits = (0..notes.len()).filter(|&i| view_tag(&ss, ct, i) == tag_of(notes[i])).collect();
    (ss, hits)
}

/// One output of a transfer as the chain shows it: its note and its owner and amount commitments.
pub type Seen<'a> = (&'a [u8], Pq, Pq);

fn open_at(s: &[u8; 32], ct: &[u8], ctx: &[u8; 32], apk: &Pq, i: usize, o: &Seen) -> Option<Opened> {
    let (rho, randomness, pad) = derive(s, ct, ctx, i);
    let mut a: [u8; 8] = o.0[o.0.len() - 8..].try_into().unwrap();
    xor_into(&mut a, &pad);
    let amount = u64::from_le_bytes(a);
    (tr::owner_commitment(apk, &rho) == o.1 && tr::amount_commitment(amount, &randomness) == o.2).then_some(Opened { rho, amount, randomness })
}

/// The ViewReceived tier: the payments received among one transfer's outputs, and the index of the address paid.
/// `ctx` is the transfer's input context.
pub fn scan_received(v: &ViewReceived, ctx: &[u8; 32], outs: &[Seen]) -> (Vec<(usize, Opened)>, Option<u128>) {
    let notes: Vec<&[u8]> = outs.iter().map(|o| o.0).collect();
    let (ss, candidates) = find_with_secret(v, &notes);
    if candidates.is_empty() {
        return (Vec::new(), None);
    }
    let first = notes[0];
    let ct = &first[..CT_LEN];
    let found: Vec<(usize, Opened)> =
        candidates.into_iter().filter_map(|i| open_at(&ss, ct, ctx, &v.apk, i, &outs[i]).map(|o| (i, o))).collect();
    if found.is_empty() {
        return (found, None);
    }
    let mut tag: [u8; TAG_LEN] = first[CT_LEN..CT_LEN + TAG_LEN].try_into().unwrap();
    xor_into(&mut tag, &tag_pad(&ss, ct, ctx));
    (found, Some(open_tag(&v.sga, &tag)))
}

/// The ViewAll tier adds the change: the wallet's own outputs among one transfer's outputs.
pub fn scan_change(self_key: &[u8; 32], apk: &Pq, ctx: &[u8; 32], outs: &[Seen]) -> Vec<(usize, Opened)> {
    let notes: Vec<&[u8]> = outs.iter().map(|o| o.0).collect();
    if !well_formed(&notes) {
        return Vec::new();
    }
    let ct = &notes[0][..CT_LEN];
    (0..outs.len())
        .filter(|&i| self_view_tag(self_key, ct, i) == tag_of(notes[i]))
        .filter_map(|i| open_at(self_key, ct, ctx, apk, i, &outs[i]).map(|o| (i, o)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type Out = (Vec<u8>, Pq, Pq);

    fn chain(notes: &[Vec<u8>], opened: &[Opened], apks: &[Pq]) -> Vec<Out> {
        notes
            .iter()
            .zip(opened)
            .zip(apks)
            .map(|((n, o), apk)| (n.clone(), tr::owner_commitment(apk, &o.rho), tr::amount_commitment(o.amount, &o.randomness)))
            .collect()
    }

    const CTX: [u8; 32] = [4; 32];

    fn seen(c: &[Out]) -> Vec<Seen<'_>> {
        c.iter().map(|(n, a, b)| (n.as_slice(), *a, *b)).collect()
    }

    fn pay(from: &Keys, to: &Keys, j: u128) -> (Vec<Out>, Vec<Opened>) {
        let addr = decode_address(&to.view.address_gen().address(j, Network::Main)).unwrap().0;
        let (notes, opened) = make(&addr, &from.self_key, &CTX, &[(To::Payer, 7), (To::Recipient, 40)], [9; 64]).unwrap();
        (chain(&notes, &opened, &[from.view.apk, to.view.apk]), opened)
    }

    #[test]
    fn blake2b_with_personalization() {
        let plain = blake2b_simd::Params::new().hash_length(32).hash(b"abc");
        let pers = blake2b_simd::Params::new().hash_length(32).personal(b"Monero").hash(b"abc");
        assert_ne!(plain.as_bytes(), pers.as_bytes());
        // the output length is part of the hash: H3 is not a prefix of H32
        assert_ne!(hn::<3>("x", &[]), hn::<32>("x", &[])[..3]);
    }

    #[test]
    fn base58_round_trip() {
        for len in 0..=24 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 255) as u8).collect();
            assert_eq!(unbase58(&base58(&data)).unwrap(), data, "length {len}");
        }
        assert_eq!(base58(&[0xff; 8]), "jpXCZedGfVQ");
        assert!(unbase58("zzzzzzzzzzz").is_none());
    }

    #[test]
    fn address_round_trip_and_checksum() {
        let k = Keys::from_master(&[1; 32]);
        let j = (1u128 << 100) + 42;
        let s = k.view.address_gen().address(j, Network::Main);
        assert!(s.starts_with("xmrqm"));
        assert_eq!(s.len(), 1765);
        let (a, n) = decode_address(&s).unwrap();
        assert_eq!(n, Network::Main);
        assert_eq!(a.keys, k.view.public());
        assert_eq!(open_tag(&k.view.sga, &a.tag), j);
        // one character changed in the checksum or the payload is caught
        for pos in [6, 40, s.len() - 1] {
            let mut b = s.clone().into_bytes();
            b[pos] = if b[pos] == b'A' { b'B' } else { b'A' };
            assert!(decode_address(std::str::from_utf8(&b).unwrap()).is_err(), "position {pos}");
        }
        // addresses of one wallet differ in the checksum, inside the visual prefix, and in the tag at the end
        let s2 = k.view.address_gen().address(j + 1, Network::Main);
        assert_ne!(s[5..27], s2[5..27]);
        assert_eq!(s[27..VISUAL_PREFIX], s2[27..VISUAL_PREFIX]);
        assert_ne!(s[s.len() - 22..], s2[s2.len() - 22..]);
        // another wallet's sga gives another index
        assert_ne!(open_tag(&Keys::from_master(&[2; 32]).view.sga, &a.tag), j);
    }

    #[test]
    fn tiers_see_what_they_should() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, opened) = pay(&alice, &bob, 7);
        let s = seen(&c);
        // Bob's ViewReceived finds the payment and the index he gave out
        assert_eq!(scan_received(&bob.view, &CTX, &s), (vec![(1, opened[1])], Some(7)));
        // Bob's FindReceived flags it without seeing the amount
        assert!(find_received(&bob.view, &s.iter().map(|o| o.0).collect::<Vec<_>>()).contains(&1));
        // Alice's ViewReceived does not see her change; her ViewAll does, from svb, Kps and the address key, and makes
        // her key images to spot spends
        assert!(scan_received(&alice.view, &CTX, &s).0.is_empty());
        let va = ViewAll::from_secret(&alice.svb, &public_spend_key(&alice.kps), alice.view.apk);
        assert_eq!(scan_change(&va.self_key, &va.view.apk, &CTX, &s), vec![(0, opened[0])]);
        assert_eq!(va.key_image(&[5; 32]), alice.key_image(&[5; 32]));
        assert_eq!(owner_key(&alice.kps, &va.kgi), alice.view.apk);
        // nobody else sees anything
        let carol = Keys::from_master(&[3; 32]);
        assert!(scan_received(&carol.view, &CTX, &s).0.is_empty());
        assert!(scan_change(&carol.self_key, &carol.view.apk, &CTX, &s).is_empty());
    }

    #[test]
    fn change_is_mandatory() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let addr = decode_address(&bob.view.address_gen().address(0, Network::Main)).unwrap().0;
        assert!(make(&addr, &alice.self_key, &CTX, &[(To::Recipient, 40)], [9; 64]).is_err());
        assert!(make(&addr, &alice.self_key, &CTX, &[(To::Recipient, 40), (To::Payer, 0)], [9; 64]).is_ok());
    }

    #[test]
    fn changed_notes_are_not_accepted() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        // the ML-KEM ciphertext, the X25519 one, Bob's view tag, Bob's amount
        for (out, pos) in [(0, 5), (0, CT_M + 3), (1, 0), (1, OUT_LEN - 1)] {
            let (mut c, _) = pay(&alice, &bob, 0);
            c[out].0[pos] ^= 1;
            assert!(scan_received(&bob.view, &CTX, &seen(&c)).0.is_empty(), "output {out} byte {pos}");
        }
    }

    #[test]
    fn small_order_points_are_refused() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        // u = 0 and u = 1 are small-order points on Curve25519
        for u in [[0u8; 32], { let mut p = [0u8; 32]; p[0] = 1; p }] {
            let (mut c, _) = pay(&alice, &bob, 0);
            c[0].0[CT_M..CT_LEN].copy_from_slice(&u);
            let notes: Vec<&[u8]> = c.iter().map(|o| o.0.as_slice()).collect();
            assert!(find_received(&bob.view, &notes).is_empty());
            let mut to = decode_address(&bob.view.address_gen().address(0, Network::Main)).unwrap().0;
            to.keys.dfr_pub = u;
            assert!(make(&to, &[3; 32], &CTX, &[(To::Recipient, 1), (To::Payer, 0)], [7; 64]).is_err());
        }
    }

    #[test]
    fn notes_are_bound_to_the_input_context() {
        // a copy of Bob's payment in another transaction (other key images) does not open: no second output with the
        // same leaf, so no shared key image
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, _) = pay(&alice, &bob, 0);
        assert!(scan_received(&bob.view, &[5; 32], &seen(&c)).0.is_empty());
        assert!(scan_change(&alice.self_key, &alice.view.apk, &[5; 32], &seen(&c)).is_empty());
    }

    #[test]
    fn view_tags_need_the_ml_kem_secret() {
        // Bob's X25519 secret alone, with another ML-KEM key, finds nothing
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, _) = pay(&alice, &bob, 0);
        let notes: Vec<&[u8]> = c.iter().map(|o| o.0.as_slice()).collect();
        assert!(find_received(&bob.view, &notes).contains(&1));
        let mut attacker = Keys::from_master(&[9; 32]).view;
        attacker.dfr = bob.view.dfr;
        attacker.dfr_pub = bob.view.dfr_pub;
        assert!(find_received(&attacker, &notes).is_empty());
    }

    #[test]
    fn sizes() {
        let alice = Keys::from_master(&[1; 32]);
        let bob = Keys::from_master(&[2; 32]);
        let (c, _) = pay(&alice, &bob, 0);
        assert_eq!(c[0].0.len(), 1147);
        assert_eq!(c[1].0.len(), 11);
    }
}
