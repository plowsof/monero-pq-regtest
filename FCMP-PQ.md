# FCMP-PQ: a regtest proof of concept of the #167 sketch

## Read this first

**This is exploratory work, not a design for Monero.** Its purpose is to find out, with running code and measurements,
whether a fully post-quantum Monero like the sketch in
[research-lab #167](https://github.com/monero-project/research-lab/issues/167) can work, and what it costs wallets,
nodes and block provers in size, time and memory. It runs on regtest only. Nothing is audited. Never use real keys or
seeds.

**Works**, on regtest:

- migrating today's outputs by seed (Polyseed, Cake, Trezor, Ledger, MyMonero, this PoC's own 25 words), or by keys
  after a wait
- a supply check: migrated amounts are public, and no more coins can come through than were ever made
- a closing height, off by default, after which today's keys no longer move coins ([the turnstile](#the-turnstile))
- splitting coins into round amounts and migrating them at random times, so that they do not lead back to you
  ([round amounts](#round-amounts)); nodes can refuse all other amounts, off by default
- private payments with hidden amounts; wallets find their own outputs
- refusing double spends, changed transactions, and old-style spends of migrated outputs
- migrations and payments go from node to node, wait in every node's pool, and are listed in blocks, so all nodes
  agree on them ([the network](#the-network)); tested with real proofs on three nodes
- a new node, or one that was away, gets all of them from the others; when a block is undone, what it lists goes back
  to the pool
- one proof for a block's transactions, checked by monerod (tested with 2 transfers), made on a CPU or a GPU; it goes
  from node to node in place of the transactions' own proofs, and is all that a new node needs of them

**Does not work yet:**

- **Making block proofs without being told to:** someone has to run the prover and hand the result to a node. A node
  can check a block proof only if it has the small key for that number of transactions, made ahead of time.
- **Folding:** monerod does not take folded blocks or folded migrations. So a block can be proved in several smaller
  proofs to save memory ([how much](#less-memory-on-a-cpu)), but they are not made into one again.
- **Paying miners:** the fee of a payment is taken from the sender, but no miner gets it.
- **Hiding where a payment came from:** no Dandelion++ and no Tor for migrations and payments, so a node's peers can
  see that it sent one first.
- **Wallets:** only the command-line tool here, `pq-wallet`; not monero-wallet-cli or the GUI. A hardware wallet's seed
  has to be on the computer.

**Missing from the design:**

- **A date for closing the key routes.** They are not safe once a quantum computer can break today's keys. The setting
  is built, the date is for Monero to agree on. The 25-word seeds of released Monero wallets have no other route.
- **FCMP++ and Carrot outputs.** Only today's outputs can migrate. The roadmap in #167 has FCMP++ first.
- **SPHINCS+ signatures, multisig, and one running proof for the whole chain**, all in the sketch.

24 December 2026. Latest changes: [What changed since 19 December](#what-changed-since-19-december); next steps: [Roadmap](#roadmap).

## In short

FCMP-PQ is a regtest proof of concept of the post-quantum sketch in
[research-lab #167](https://github.com/monero-project/research-lab/issues/167), running in a patched monerod.

- **Membership and spend:** one STARK per transaction proves a BLAKE2s Merkle path over every output, the balance,
  and the key image `H(kgi, leaf)`.
- **Hash:** BLAKE2s, the sketch's alternative to Poseidon, inside every transaction proof and its commitments and
  transcript. No Poseidon in the transaction proofs.
- **Notes:** X-Wing (ML-KEM-768 + X25519), laid out as in Jamtis-383 wherever a KEM allows.
- **Migration:** our own BLAKE2s STARK proves that a legacy output is yours (every seed scheme, view and spend keys)
  and moves it into the PQ tree. It replaced SP1 on 20 December, so no proof monerod checks has Poseidon in it.
  What each wallet needs: [Migrating a wallet](#migrating-a-wallet). A 25-word seed of today's Monero wallets cannot
  take the seed route.
- **Chain bloat:** a block's transaction proofs fold into one recursive STARK, BLAKE2s inside and out: a
  block's 42 transaction proofs (16.7 MB) become one proof of 1.27-1.63 MB folded as a tree, or 4.99 MB in one
  circuit (see [Recursion](#recursion-with-blake2s)). Monerod checks
  block proofs, drops the transaction proofs one covers, and sends it to other nodes (tested with 2 transfers). Day
  proofs fold block proofs again: 8 block proofs (11.9 MB) become one 2.26 MB proof (bench/results/recursion-day.txt).
- **Security:** STARKs only (no pairings, no trusted setup), 131 bits *proven* on every layer, not conjectured
  (128 bits with the 256-bit digests).
- **Status:** the full regtest test passes with real proofs: migrations of every seed scheme (Polyseed included),
  transfers, undone blocks, a restart, and a new node that gets it all from another one. Nothing is audited.

## The #167 sketch, part by part

The proof side follows the sketch closely. The key exchange and spend authorization do not: the PoC uses a KEM
(ML-KEM) where the sketch uses a NIKE (MIKE), and has no SPHINCS+ layer yet.

| #167 sketch | FCMP-PQ | same? |
|---|---|---|
| FRI zk-STARK with recursion, Poseidon on KoalaBear, or alternatively Blake2s | Plonky3 FRI STARK on KoalaBear with BLAKE2s, degree-8 extension for challenges; transaction and migration proofs verified inside a BLAKE2s recursion circuit, proved with BLAKE2s again | yes, with the alternative hash |
| hash output 8 × 31 = 248 bits | BLAKE2s-256 digests (256 bits), carried as 16 limbs of 16 bits | about the same |
| output = hash commitment `C = H(S_ps ‖ a ‖ r)`, a leaf of the output tree | owner commitment `H(owner key, rho)` and amount commitment `H(AMOUNT; r, a)`, leaves of a BLAKE2s Merkle tree of all outputs | yes, in shape |
| key image `H(s_gi ‖ C)`, not bound to the position, so transactions can be chained | `H(kgi, leaf)`, kgi = Jamtis generate-image key, leaf = H(owner commitment, amount commitment) | yes. The output secrets are bound to the input context, so a sender cannot repeat a leaf |
| membership: Merkle path inside the STARK | the same | yes |
| balance and 64-bit range inside the STARK | the same | yes |
| one proof per transaction, a couple hundred KB | one proof per transaction, 398-400 KB (1 in, 2 out; one canonical shape, 4 in, 16 out) | larger |
| spend authorization: SPHINCS+ signatures proven in the STARK, t-of-n multisig | knowledge of the spend key kps inside the STARK; no SPHINCS+, no multisig | **not yet** |
| key exchange: X448 + MIKE, one ephemeral pair for all outputs, 136 B a transaction | X-Wing (X25519 + ML-KEM-768), one ciphertext per recipient, 1,120 B | **differs** |
| no view tags; scan by recomputing `C`, about 5 ms a transaction | 3-byte view tags from the whole X-Wing secret (X25519 and ML-KEM), so solving X25519 does not find outputs; 65 µs to scan a transaction that is not yours ([notes.txt](bench/results/notes.txt)) | differs |
| encrypted payment ID (Twofish), addresses of 250-300 characters | Jamtis-383 layout: AES-192 address index (a UUID, as in its appendix B), 1,765 characters (the ML-KEM key is 1,184 B) | differs |
| one recursive proof that trails the chain tip, folding each new block into the last | block proofs over BLAKE2s built and measured (up to 71 transaction proofs in one, 142 as two folded into one; a block at today's volume is about 42); folding block proofs into one trailing proof not built | **not yet** |

**Hash:** BLAKE2s for everything inside the transaction and migration proofs (tree, commitments, key images, FRI
and Merkle commitments, transcript). Blake2b only for the wallet's own derivations outside the proofs, as in Jamtis.
The one place Poseidon is left is an optional step: SP1 can still fold several proofs into one for the tests
(`pq-aggregate`). Monerod does not need it, and the BLAKE2s recursion (below) folds proofs without it. What BLAKE2s costs against
Poseidon2: see [BLAKE2s against Poseidon2](#blake2s-against-poseidon2).

## What changed since 19 December

- **Migrations and payments in every node's pool and in blocks, and block proofs sent between nodes** (24 December):
  a new node caught up, and checked everything, when no node had the payments' own proofs any more
  ([the network](#the-network)).
- **A rule for round amounts** (24 December): with `--pq-round-amounts` nodes refuse migrations of any other amount,
  until the closing height ([round amounts](#round-amounts)).
- **A supply check and a closing height** (23 December): migrated amounts are shown and counted against all coins ever
  made, and `--pq-keys-close-height` ends old-style spends and migrations by keys ([the turnstile](#the-turnstile)).
- **Migrating in round amounts** (23 December): `pq-wallet split` and `migrate --pieces`, as Zcash's draft ZIP 318 does
  it ([round amounts](#round-amounts)).
- **Migrations measured by wallet** (23 December): on 4 cores every kind takes 11-13 s and under 7 GB, except
  Polyseed, 177 s and 5.3 GB ([Migrating a wallet](#migrating-a-wallet)).
- **Polyseed on an 8 GB computer** (23 December): 5.3 GB instead of 12.9 and 177 s instead of 260, for 33.5 MB of
  proofs instead of 24.6 ([polyseed-memory.txt](bench/results/polyseed-memory.txt)). The figures below for 500 rounds
  a segment, and all folds, are of the version before. The full regtest test passes with it, in 14 minutes, and with
  the block tools of 23 December.
- **Folding migrations on a GPU** (23 December): a whole Polyseed migration in 29.0 s and 99 GB against 101.5 s and
  276 GB on the CPU; eight spend-key migrations in 48.7 s and 183 GB against 126.3 s and 371 GB
  ([migrations on a GPU](#migrations-on-a-gpu)).
- **Less memory without a GPU** (23 December): a 42-transaction block proof needs 206 GiB instead of 241 in the same
  time, or 103 GiB as two halves and a fold, in 135 s instead of 99 ([less memory](#less-memory-on-a-cpu)).
- **Block and day proofs on a GPU** (22 December). [pq-gpu-prover](https://github.com/plowsof/pq-gpu-prover) (our
  CUDA code, MIT) proves the 42-transaction block in 32.5 s on an RTX 3090, against 95.7 s on a 24-core CPU, in a
  third of the memory. 71 transactions in one proof take 40.2 s (CPU: 111.1 s), and 142, as two proofs folded into
  one, 103.0 s: proving alone, inside Monero's 120 s block time ([on a GPU](#on-a-gpu)).
- **SP1 is out of the migrations.** Our migration STARK ([pq-zk/p3-migration](pq-zk/p3-migration): BLAKE2s,
  Keccak, SHA-256, SHA-512, field-product, fixed-base scalar-multiplication and secp256k1 tables) proves every seed
  scheme SP1 did and is now the default in the wallet and monerod. A migration proof went from about 17 MB to
  5.7 MB once the field and scalar products moved into tables of their own, and up to 64 migrations share one
  proof. A proof that leaves a table out does not pay for it.
- **Polyseed in segments.** Polyseed's 10,000 PBKDF2 rounds made one proof that needed 158 GB of RAM. They are
  now split into segment proofs chained by BLAKE2s commitments: 13.8 GB at 500 rounds a segment, 25 MB of proofs
  (5.3 GB and 33.5 MB since 23 December, above).
  The recursion folds a whole Polyseed migration, segments and migration proof, into one proof: at
  500 rounds a segment, 24.6 MB becomes 5.3 MB (276 GB to fold); 15.1 MB becomes 5.0 MB at 1000, and 9.3 MB
  becomes 2.65 MB at 2500.
- **24 bits of grinding** on transaction and migration proofs, with fewer queries for the same 131 bits: a
  transaction proof is 397-400 KB instead of 427 KB, made in 1.7 s on a 2019 laptop instead of 1.4 s. An AVX2 BLAKE2s that hashes
  eight leaves at once made the prover about 1.5 times faster.
- **A transcript a circuit can replay.** The proofs' Fiat-Shamir transcript (BLAKE2s, `HashChallenger`) now makes a
  field element from 24 bytes reduced mod p, with no rejection loop, so the recursive verifier has a fixed shape. The
  bias is about 2^-160.
- **Jamtis-383 revision 9364581b checked** (21 December): the wallet reproduces its Polyseed and hash test vectors
  and the address tag of its appendix C.2.1 (AES-192 under a 24-byte s<sub>ct</sub>, new in that revision).
  It uses the draft's UUID address indices, and its hash labels are prefix-free as appendix A asks (see
  [below](#where-the-wallet-departs-from-jamtis-383)).
- **Recursion over BLAKE2s proofs works** (21 December), on Plonky3-recursion: migration and transaction proofs are
  verified inside a circuit whose own proof is BLAKE2s too. A BLAKE2s table at one round a row made those proofs a
  third of their first size. See [Recursion with BLAKE2s](#recursion-with-blake2s).

## Where the wallet departs from Jamtis-383

The wallet ([pq-zk/script/src/jamtis.rs](pq-zk/script/src/jamtis.rs)) copies the
[Jamtis-383 gist](https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801) except the key exchange and what
follows from it. It was checked against the 17 December revision: the one gap, aborting when the X25519 secret is
zero (a small-order point), is fixed on sender and receiver, with a test. After tevador's review on 18 December, the
key image no longer binds the leaf position, and view tags no longer come from X25519 alone.

Against revision 9364581b (21 December), with its test vectors:

- **Polyseed:** Alice's mnemonic decodes with the jamtis flag set, and `polyseed_keygen` gives
  s<sub>m</sub> = `40be31fe…`, as in appendix C.1. The PBKDF2 that the migration STARK proves gives the same bytes
  (a test in [pq-zk/relation/src/kdf.rs](pq-zk/relation/src/kdf.rs)).
- **Hash-only keys:** s<sub>vb</sub>, s<sub>gp</sub>, s<sub>vr</sub>, s<sub>fr</sub>, s<sub>ga</sub>, s<sub>ct</sub>
  all match the vectors (a test in jamtis.rs), s<sub>ct</sub> at its new 24 bytes; so does Alice's default-address tag
  j' = `d9680bc1…`, AES-192 of the Nil UUID under that s<sub>ct</sub>. The keys and addresses on 383-bit curves are not ours to check: this
  wallet has no curve keys.
- **Address indices (appendix B):** default (Nil UUID), named, random (v4) and accounted indices, with the draft's
  "donations" example; `pq-wallet address --index` takes a UUID, `name:TEXT`, `random` or `account:N`.
- **Labels (appendix A):** the wallet's own labels (prefixed `JamtisPQ `) are prefix-free too, checked by a test;
  "amount" became "amount pad" for that.
- **Key image base:** the new `H_p("Key image base" ‖ K_o)` does not apply here: our key image is `H(kgi, leaf)` in
  the STARK.

The same as Jamtis-383:

- Key tiers Master, ViewAll, ViewReceived, AddrGen, with the same tree (kps, svb, sgp, kgi, svr, sfr, dfr, sga, sct).
  There is no separate FindReceived tier: the view tags need the ML-KEM secret too (see below).
- Blake2b with personalization, output length per use; kps and kgi are the same 48 bytes from H48.
- Mandatory change, 3-byte view tags, 8-byte encrypted amount, 16-byte address index under AES-192, no payment ID.
- Address header, 128-bit checksum and base58, with `xmrq` instead of `xmr1` so a Jamtis wallet refuses it.

Different, and why:

| Jamtis-383 | FCMP-PQ | why |
|---|---|---|
| M-383 Diffie-Hellman | X-Wing: X25519 + ML-KEM-768 | M-383 falls to a quantum computer. If another KEM or NIKE is picked, only this module changes |
| spend keys become Helios-383 points (`Ks = kgi G + Kps`) | address key `H(kps, kgi)`, key image `H(kgi, leaf)`, inside the STARK | points are what a quantum computer breaks |
| address tag in every enote | once per transaction | one KEM ciphertext has one recipient |
| view tags from the M-383 secret, for a FindReceived tier | view tags from the whole X-Wing secret; no FindReceived tier | a view tag from X25519 alone would let a quantum attacker who knows the address find its outputs |
| output secrets and j' mask bound to `input_context` | the same: a hash of the transaction's key images, which the daemon now lists with each output | |
| unlinkable addresses, Janus protection | addresses of one wallet share keys and can be linked | a KEM key cannot be rerandomized; #167 has the same limit |

By the figures in #167, the X448 + MIKE pair would remove most of the size cost: it is non-interactive, so one 136-byte
ephemeral pair serves every output, and addresses drop to about 300 characters. MIKE (ePrint 2026/2377) has not been
tried here yet.

## Sizes and chain growth

Only measured figures are shown here. Block proofs over BLAKE2s are built and measured, but monerod does not use
them yet, and day proofs are measured only up to 8 blocks, so the chart keeps every transaction's proof; the table adds the block-proof
case from the measured proof sizes.

With BLAKE2s everywhere, a transaction is about 400 KB: a 398-400 KB proof, 1,158 B of notes and a 232 B
statement. Kept in every transaction, that grows the chain by 4.4 TB a year at today's volume.

![Full node size with BLAKE2s proofs](bench/charts/chain-growth-blake2s.png)

The chart holds today's mainnet volume flat (30,347 transactions a day, about 42 a block), with every transaction
1 in, 2 out. That is a scenario, not a forecast: the sizes in it are measured, the volume and the shape are fixed.

| design | per transaction | chain growth a year at today's volume | source |
|---|---|---|---|
| Monero today (CLSAG ring 16 + Bulletproofs+) | 1.5 KB | 28 GB | mainnet's real growth, with its real mix of shapes |
| FCMP++ and Carrot (255-bit curves) | 7.3 KB (7,257 B) | 80 GB | measured: a 1-in, 2-out transaction built and serialized by the stressnet release v0.19.0.0-beta.3.1's own test at 6 tree layers, as mainnet needs ([bench/fcmp-sizes.sh](bench/fcmp-sizes.sh), [fcmp-sizes.txt](bench/results/fcmp-sizes.txt)). Not post-quantum |
| FCMP-PQ, proof kept in every transaction | 400 KB | **4.4 TB** | measured: proofs of 398,460 and 399,804 B in the full regtest test at 24 bits of grinding ([e2e-polyseed-bundle.txt](bench/results/e2e-polyseed-bundle.txt)), plus the notes and statement monerod stores with them |
| FCMP-PQ with block proofs | 400 KB relayed; 120.2 KB kept: the notes and statement (1,390 B) and a 42nd of a block proof | **1.3 TB** | measured: 42 transaction proofs folded into one 4,991,899 B block proof, bound to their statements ([recursion-block.txt](bench/results/recursion-block.txt)); counts monerod keeping the block proof in place of the transaction proofs, which it does not do yet |

FCMP++ on 383-bit curves, as Jamtis-383 assumes, is built only as far as its membership proof
([bench/fcmp383](bench/fcmp383)): the Helios-383 and Selene-383 cycle from tevador's curve gist, plugged into
FCMP++'s own code (monero-oxide at the commit the stressnet builds). The circuit packed each discrete logarithm into
256 slots, which only fits 255-bit scalars; at 383 bits each discrete logarithm and divisor takes 384 slots, and the
coordinates of an input's points get 128 of their own. With that, proofs prove and verify at 1 to 7 layers, a proof
against another tree is refused, and each proof is exactly the size the generalised size formula gives. The
original curves still pass upstream's own test. Measured at mainnet's 6 layers: **11,232 B**, 1.93 times the 5,824 B
on today's curves ([fcmp383.txt](bench/results/fcmp383.txt)). A whole 383-bit transaction is not built, so it has no
row in the table or the chart.

What stays on chain per transaction once proofs are folded is public data: the notes (1,158 B, mostly the ML-KEM
ciphertext), the key image, the output commitments, the fee and the root (232 B, all 32-byte values).

Relay is the cost that stays: a 400 KB transaction is about 265 times today's. Over Tor or I2P it fits only with
`--tx-proxy ...,disable_noise`: monerod's default noise mode sends a transaction in at most 20 fixed 3 KiB fragments
(`CRYPTONOTE_MAX_FRAGMENTS`, `CRYPTONOTE_NOISE_BYTES`), 60 KiB in all, and refuses anything larger. With
`disable_noise` it goes as one ordinary message (levin allows 100 MB, a transaction 1 MB), without the fixed-size
cover traffic. Not tried over Tor in this PoC yet.

Transaction relay v2, now in Monero's master (4d9b845a2), sends a 32-byte hash to each peer and the transaction
only to a peer that asks for it, so each node downloads a transaction once instead of about 23 times. Simulated with
the measured 400,522-byte transaction and today's 30,347 transactions a day
([bench/relaysim.py](bench/relaysim.py) `blake2s`, [relay-sim-blake2s.txt](bench/results/relay-sim-blake2s.txt)):

| relay | an average node downloads a day | rate |
|---|---|---|
| Monero today (1.5 KB transactions, push) | 1.05 GB | 12 KB/s |
| FCMP-PQ with today's push relay | 279 GB | 3.2 MB/s |
| FCMP-PQ with transaction relay v2 | 12.2 GB | 141 KB/s |

Every node holds a transaction about 14 s after the wallet sends it, most of it the Dandelion++ stem (about 13 s).
Assumed in the simulation: 5,000 reachable nodes (the census counts about 5,900 a day) and as many unreachable ones,
links of 20 Mbit/s with 20 to 150 ms latency. The v2 figure is close to transactions times size whatever those are;
they move the push copy count and the times. Not simulated: v2's re-request after a 30 s timeout, and the extra load
on reachable nodes, which have about three times the peers.

## Migrating a wallet

Migrating means proving that you own your old outputs, so that they move to the PQ tree and cannot be spent the old
way again. The proof shows neither your keys nor which output it is. [hf16_pq](https://github.com/perfect-daemon/monero-enhanced/tree/master/hf16_pq)
sets the rules, and has two routes:

- **By seed: straight away.** The proof covers how the seed becomes the spend key. That step has to be a hash, which
  a quantum computer cannot undo, so knowing the seed proves ownership even after it has found the spend key.
- **By keys: after a wait** (`--pq-migration-delay`). A quantum computer could find these keys, so the new output
  appears only after the wait, and a migration of the same output by seed takes its place.

**The length of the wait is not a Monero rule, and nobody has agreed on one.** The default here is 2 years because
[hf16_pq's code](https://github.com/perfect-daemon/monero-enhanced/blob/be3ec962bccce463e29bb8afbce33f3fc19ed8fad345dabcf972006792b8d1a8/hf16_pq/pq_hf16.hpp#L739-L740)
has that number; it gives no reason for it. During the wait the old output cannot be spent either. That part is ours,
in monerod: otherwise it could be spent the old way and still appear as a new output later.

The wait does not help the released wallets' 25 words: they have no seed route to step in with. Their owners can
avoid it by sending their coins to a wallet with another kind of seed (Polyseed, for example) before migrating.

| wallet | route | seed's strength against a quantum computer | proof | time | peak RAM | computer |
|---|---|---|---|---|---|---|
| **monero-wallet-cli, GUI and RPC, as released** (25 words) | keys | none: the words are the spend key itself | 5.7 MB | 10.7-12.0 s | 5.4-6.6 GB | 8 GB |
| **Polyseed** (Feather, 16 words) | seed | at most 89 bits | 33.5 MB (21 proofs) | 177 s | 5.3 GB | 8 GB |
| **Cake** (BIP39) | seed | 24 words: at most 128 bits; 12 words: 76 | 7.8 MB | 12.4 s | 6.9 GB | 8 GB |
| **Trezor** | seed | 24 words: at most 128 bits; 12 words: 76 | 6.1 MB | 12.2 s | 6.6 GB | 8 GB |
| **Ledger** (24 words) | seed | at most 128 bits | 5.7 MB | 12.9 s | 6.7 GB | 8 GB |
| **MyMonero** (13 words) | seed | at most 64 bits | 5.7 MB | 11.2 s | up to 6.7 GB (run with Ledger's) | 8 GB |
| **this PoC's wallet** (25 words, hashed) | seed | at most 128 bits | the same steps as Ledger's | | | 8 GB |

The strengths are from perfect-daemon's [specification](src/pq_migration/MIGRATION_PROOF.md), which lists more seed
lengths. One output, on 4 cores (8 threads) of an EPYC 7443, 23 December 2026 ([migration-types.txt](bench/results/migration-types.txt)).
Polyseed ran on 4 cores of an EPYC 7F52, where the version before took the same time as on the 7443 (260 and 261 s).
No GPU is used. "Computer" is the RAM to have, with room for the system; no 8 GB machine was tried, and
phones were not. On a 2019 laptop (2 threads) the spend-key proof took 34 s.

- **More outputs** share one proof, up to 64, at the same size but with more RAM: 8 outputs by keys took 23 GB. With
  little RAM, prove them one at a time.
- **Polyseed is the heavy one** because its 10,000 PBKDF2 rounds are in the proof, cut into segments that are proved
  one after another. It needed 12.9 GB and 260 s until 23 December, for 24.6 MB of proofs. Two changes: the migration
  proof now proves only the last round (it had a segment's worth), and the proofs use blowup 8 instead of 16, at the
  same proven security. Segments of 1,000 rounds make 21.7 MB of proofs and need 9.1 GB (`PQ_POLYSEED_PIECE=1000`)
  ([polyseed-memory.txt](bench/results/polyseed-memory.txt)).
- **Blowup 8 for the other wallets** (`PQM_LOG_BLOWUP=3`) needs 3.1-3.9 GB instead of 5.4-6.9, with proofs of
  8.7-12.1 MB instead of 5.7-7.8. Not the default.
- **Hardware wallets:** the proof needs the seed's bytes on the computer that makes it. Having the device make it, or
  hand them over, is not built.
- **Folding is not the wallet's job.** Whoever builds the block folds migration proofs into one smaller proof, which
  takes a big machine ([migrations on a GPU](#migrations-on-a-gpu)). monerod does not take folded migrations yet.

### The turnstile

A turnstile is the one-way gate between the old outputs and the new ones. #167 names
[jeffro256's design](https://gist.github.com/jeffro256/146bfd5306ea3a8a2a0ea4d660cd2243); this PoC follows
perfect-daemon's hf16_pq. They cover different outputs, and Monero could need both:

| | this PoC (hf16_pq) | jeffro256's |
|---|---|---|
| outputs it takes | today's | FCMP++ ones, received by Carrot accounts |
| amount | public | public |
| which output moves | hidden | public |
| total migrated | counted, and capped at all coins ever made | can be tracked (optional in the design) |
| proof | a STARK, 5.7-33.5 MB | the values themselves and a signature |

- **Supply check.** Each migration shows its amount, and the randomness that opens the new output's amount commitment to
  it. The proof already ties that commitment to the old output, so the proofs did not change. monerod adds up what has
  come through and refuses a migration that would take the total over the coins ever made, which it counts from the
  blocks (`pq_migration_info`: `supply`, `migrated_amount`, `waiting_amount`).
- **What the cap does:** it bounds the damage, whatever breaks. It cannot tell false coins from real ones: if false ones
  use it up, the last owners to come are shut out. So migrations by keys that still wait do not take room from
  migrations by seed, and one that no longer fits when its wait ends gets no output.
- **What it costs in privacy:** which output moved stays hidden, but the amount is public, so whoever paid you that
  amount can recognise it, unless you migrate in [round amounts](#round-amounts).
- **The closing height** (`--pq-keys-close-height`, off by default). From that block on, monerod refuses old-style spends
  and migrations by keys; migrations by seed stay open. Closing the key routes alone would not help: whoever breaks a
  key could pay the coins the old way to a wallet with a seed, and migrate that at once. **For the 25-word seeds of
  released wallets it is a deadline:** coins still on one after it are lost.
- **The key routes** rest on today's keys. In the [specification](src/pq_migration/MIGRATION_PROOF.md), proving with
  the spend key alone does not pin a hidden amount, so whoever breaks the discrete logarithm could claim more than the
  output holds. Adding the view key pins the amount, but not who owns it. The wait gives an owner with a seed time to
  step in.
- **The payment side** asks a turnstile only for an owner commitment, an amount commitment and a note, so another one
  should fit in front of it. Not tried.

#### Round amounts

Migrated amounts have to be public to be counted. What helps is that many people migrate the same ones. This is how
[Zcash's draft ZIP 318](https://github.com/zcash/zips/blob/main/zips/zip-0318.md) moves coins between its pools, and
tevador proposes round amounts for Monero:

1. `pq-wallet split`: today's wallet pays itself its balance in pieces of 1, 2 or 5 times a power of ten, from 0.01 to
   10,000 XMR. 123.45 becomes 100, 20, 2, 1, 0.2, 0.2 and 0.05. Amounts are hidden there, so nobody sees the split. What
   is under 0.01 stays behind.
2. `pq-wallet migrate --pieces`: migrates each piece with its own proof, in a random order, after a random wait: 82
   minutes on average and 12 hours at most, as in ZIP 318. Seven pieces take about 10 hours.
3. In the new wallet they can be put together again, with amounts hidden.

Somebody watching sees that someone moved 20, not whose it was, nor which other pieces are theirs. What still shows:

- **The crowd:** it only hides you among others who migrate. Few do with 5,000 XMR.
- **The kind of wallet:** the route is public, and proofs of different seeds differ in size, Polyseed's the most.
- **Your address on the network:** pieces sent from one IP address belong together. The nodes here do not hide where a
  migration came from ([the network](#the-network)); a real wallet should send them over Tor.
- **A quantum computer, later:** it could match each piece to the old payment that made it, as it could undo the privacy
  of today's payments.

The price is a proof for every piece, 5.7 MB or more, 33.5 MB with Polyseed. Folding them per block would shrink that;
monerod does not take folded migrations yet. The split is an old-style payment, so it has to be made before the closing
height.

By default monerod takes amounts that are not round, so a wallet that does not split stands out. With
`--pq-round-amounts`, the same on every node, it refuses them. From the closing height on it takes every amount again:
nobody can split any more then, and the rule would shut out all who had not.

**Proposals being discussed now** are for a different step, from today's outputs to FCMP++ on larger curves
([research-lab #170](https://github.com/monero-project/research-lab/issues/170)), which is not post-quantum. The
question is the same, though: how to count what goes through, and whether the gate ever closes. As of 23 December 2026
nothing is decided.

- [jeffro256's](https://gist.github.com/jeffro256/7180bc3362cccf9ba7f21e4680e1326f): migrations show their amounts,
  and nodes keep a running total and refuse blocks that take it over the supply. No end date.
- [tevador's](https://gist.github.com/tevador/779adf19044683ab610393fd0c06cc5a): the same kind of cap, with a way to
  split coins into round amounts for privacy. It needs no deadline, but one could be set.

## The network

A migration or a payment with its proof is one *item*. It is too big for a Monero transaction (at most 1 MB): 0.4 MB
for a payment, 5.7 MB for most migrations, 33.5 MB for a Polyseed's.

1. **Sending.** A node that gets an item checks it, keeps it in its pool, and tells its peers the item's ID, 32 bytes.
   A peer that lacks it asks one node for it, and another if that one does not answer. So each node downloads an item
   once. Whoever sends a wrong proof is dropped.
2. **Mining.** A block lists the IDs of its items in its miner transaction, not the items, so its proof of work covers
   the list. All nodes apply the items of a block in the same order. A node that gets a block with items it lacks asks
   for them first, and one that lists a wrong item is refused.
3. **Undoing.** What the PQ side looks like follows from the chain's blocks alone. When a block is undone, its items
   go back to the pool and into a later block.
4. **Catching up.** A node that was away, or is new, asks for the items of the blocks it downloads, and checks every
   proof.
5. **Block proofs.** A block proof for payments in the chain goes from node to node like an item, together with those
   payments, about 2 KB each, but without their own proofs. A node checks it once and drops the own proofs. Asked for
   one of these payments, it answers which block proof has it, and the other node fetches that one. So a new node gets
   one proof for many payments, and never needs their own.

   In the test ([block-proofs-between-nodes.txt](bench/results/block-proofs-between-nodes.txt)) this was 1.83 MB in place
   of 0.81 MB, as a block proof of 2 payments is bigger than their own. It is smaller with more of them: 4.99 MB in place
   of 16.7 MB for 42.

The limits, the first two for a real network to agree on:

- The items of one block may be 100 MB together (`--pq-block-max-mb`, the same on every node), at most 1,024 of them.
- An item may be 45 MB. A pool holds 1 GB of them, for 3 days.
- Fees of PQ payments do not go to the miner yet, so nothing pays for the space.
- Where an item came from is not hidden: there is no Dandelion++ for them, and they are not sent over Tor or I2P.
- After a block is undone the new outputs can land in another order. A payment proved against the old one then has to
  be proved again.
- A node that was away when a block proof went round is not told later, and keeps the own proofs it has.
- A node without the key for a block proof cannot check it. If nobody has the own proofs any more, it cannot catch up.

`tests/pq_migration/relay_test.py` tries all of this with up to four nodes and made-up proofs, including a chain split
and a node that sends wrong proofs; `zk-e2e.sh` runs three nodes with real ones.

## Soundness and proving cost

Every layer is proven to at least 128 bits. The block-proof figures below are from the Poseidon2 version, which
has been removed; they show what folding cost there, not what BLAKE2s will cost.

All figures are from the full regtest test of 20 December on a rented server (AMD EPYC 7763, 32 threads used),
unless marked laptop (Intel i5-10210U from 2019, 2 threads).

| proof | size | prove | peak RAM | check |
|---|---|---|---|---|
| transfer, 1 in, 2 out | 397-400 KB | 0.3-0.4 s; laptop 1.7 s (best of 3) | 0.5 GB | 11-14 ms |
| migration, spend key or view key, 1 output | 5.7 MB | 6.2-6.5 s; laptop 34 s | 5.3-6.3 GB | 2.3 s |
| migration, 8 outputs in one proof | 5.8 MB | 17.8 s | 23 GB | 2.6 s |
| migration from a seed (this PoC's 25-word seed, 2 outputs) | 5.7 MB | 8.2 s | 8.7 GB | |
| migration from a Cake seed (BIP39) | 7.8 MB | 6.7 s | 6.6 GB | |
| migration from a Polyseed before 23 December, 20 proofs (19 segments of 500 rounds + the migration) | 24.6 MB | 132 s | 13.0 GB | 20 s |
| migration from a Polyseed, one proof | 6.6 MB | 71.5 s | 158 GB | |

The whole regtest test (16 migrations, 4 transfers, rollback, restart) ran in 12 minutes. On a restart, monerod checked
every proof again in 37 s; since 24 December it does not have to. With three nodes, on another machine (30 CPUs, 24
December), the test took 27 minutes, and a new node got 140 blocks and their 12 items from another node, about 80 MB,
and checked every proof, in 61 s ([three-nodes.txt](bench/results/three-nodes.txt)). Migrations are rare (once per
legacy wallet), so their size matters less than a transfer's; the recursion is meant to fold them and their segments
into one proof each.

Polyseed by segment length ([polyseed-segments.txt](bench/results/polyseed-segments.txt)):

| rounds a segment | segments | all proofs | prove | check | peak RAM |
|---|---|---|---|---|---|
| none | 0 | 6.6 MB | 71.5 s | | 158 GB |
| 2,500 | 3 | 9.3 MB | 126 s | 4.5 s | 64 GB |
| 1,000 | 9 | 15.1 MB | 108 s | 11.5 s | 21 GB |
| 500 (the default until 23 December) | 19 | 24.7 MB | 137 s | 20 s | 13.8 GB |
| 250 | 39 | 44.3 MB | 212 s | 40 s | 10.6 GB |

A segment proof is about 1 MB at any length, the fixed cost of a STARK at 128 bits. Below 500 rounds the migration
proof itself set the peak, as it still proved a segment's worth of rounds
([since changed](#migrating-a-wallet)).

Longer segments, on an EPYC 7443, four runs side by side on 11 threads each, so their times compare only with each
other ([migration-types.txt](bench/results/migration-types.txt)):

| rounds a segment | segments | all proofs | prove | check | peak RAM |
|---|---|---|---|---|---|
| 500 | 19 | 24.6 MB | 185 s | 43.8 s | 13.1 GB |
| **2,000** | 4 | 10.3 MB | 112 s | 11.5 s | **34.9 GB** |
| 2,500 | 3 | 9.3 MB | 144 s | 9.9 s | 63.6 GB |
| 4,000 | 2 | 8.3 MB | 103 s | 7.3 s | 60.7 GB |

A round is 128 rows of the SHA-256 table, whose height is a power of two: 500, 2,000 and 4,000 rounds fill 98% of
theirs, 2,500 only 61%. So 2,000 needs about half the RAM of 2,500 and is faster.

### What is used

| piece | what it is | role here |
|---|---|---|
| [Plonky3](https://github.com/Plonky3/Plonky3) 0.9 | Polygon's STARK library in Rust (AIR tables, FRI, Merkle commitments) | the transaction proof: a hand-written AIR of 691 columns by 4,096 rows |
| [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion) | a circuit that verifies a Plonky3 proof inside another Plonky3 proof | verifies transaction and migration proofs for block proofs, extended on [a public branch](https://github.com/plowsof/Plonky3-recursion/tree/blake2s-recursion): a BLAKE2s compression table (one round a row), BLAKE2s Merkle checks and transcript in the circuit, a single-table verifier with any transcript |
| KoalaBear field | the prime 2^31 − 2^24 + 1, fast on CPUs and GPUs | all arithmetic. Challenges come from its degree-8 extension (about 2^248), which is what makes the FRI bound provable at 128 bits |
| BLAKE2s | a standard 32-bit hash (RFC 7693), with no algebraic structure | Merkle trees, commitments, key images, the transcript; 256-bit digests; half a round a row in the AIR, 22 rows a hash |
| FRI | the low-degree test behind the STARK; soundness rests only on the hash | settings below |
| [pq-gpu-prover](https://github.com/plowsof/pq-gpu-prover) (CUDA, MIT) | our GPU code for Plonky3 over KoalaBear with BLAKE2s: trace extension (NTTs), BLAKE2s Merkle trees, constraints; tables bigger than the card in column slices | block and day proofs ([on a GPU](#on-a-gpu)); its results equal Plonky3's word for word |

### Proven bits, every layer

The bound is BCIKS20 in the Johnson regime, not the conjectured capacity bound (refuted in ePrint 2025/2046 and
2026/782); computed by [bench/soundness.py](bench/soundness.py). Queries follow `ceil(2 (131 − grinding) / log2
blowup)`. At degree 8 the commit term stays below 2^-145 even for the largest migration table, so the queries set
the figure. The 256-bit BLAKE2s digests cap every layer at 128 bits against collisions.

| layer | blowup | queries | grinding | proven |
|---|---|---|---|---|
| transaction proof | 16 | 54 | 24 bits | 131 bits |
| migration proof | 16 | 54 | 24 bits | 131 bits |
| Polyseed segments and their migration proof | 8 | 72 | 24 bits | 131.2 bits |
| block proof (outer layer), 2^20 rows | 8 | 72 | 24 bits | 131.2 bits |
| block proof (outer layer), 2^21 rows | 4 | 107 | 24 bits | 129.8 bits |
| block proof (outer layer), 2^22-2^23 rows | 2 | 214 | 24 bits | 128.6 bits |

A larger blowup needs fewer queries for the same bits, but every table grows with it. The block proof's outer layer
uses the largest blowup that fits the box's memory: 8 for one proof, 4 for 16 transaction proofs, 2 above that.
At blowup 4 and 2 the query formula leaves a little less than 131 bits (the bound's per-query term is weaker at a
low blowup); every layer stays at or above the 128 bits the digests allow.

### Times

Poseidon2 version: same block, same build, CPU then GPU, 18 December 2026, from a clean checkout of master at
that time. CPU: AMD EPYC 9654, 32 threads. GPU: RTX 4090.

| | CPU | GPU |
|---|---|---|
| whole block, 42 transactions | 38.0-39.9 s | **20.8-21.0 s** |
| block proof after its last transaction arrives | 5.1 s | **2.0 s** |

- With BLAKE2s, a wallet makes a transaction proof in 1.7 s on a 2019 laptop (2 threads, best of 3, at the current
  settings: [transfer-pow28.txt](bench/results/transfer-pow28.txt)), and a node checks it in 11-14 ms.
- Block proofs with BLAKE2s, 32 threads: 16 transaction proofs take 50 s to build the circuit, 4.1 s to run it and
  74 s to prove it; a block's 42 take 152 s, 11 s and 226 s
  ([recursion-block.txt](bench/results/recursion-block.txt)).
  Building the circuit depends only on the block's shape, so a prover can keep it. The Poseidon2 fold took about
  0.9 s a transaction on 32 threads; with BLAKE2s, proving a block takes about 5.4 s a transaction.
- Block proofs with BLAKE2s on a GPU: a block's 42 transaction proofs are proved in 32.5 s on an RTX 3090 against
  95.7 s on an EPYC 7443 (23 threads); see [on a GPU](#on-a-gpu).

## BLAKE2s against Poseidon2

The transaction proof the PoC now uses has no Poseidon at all, BLAKE2s in the relation and in the proof's own
commitments and transcript. It was 424 KB at 16 bits of grinding: 1.6 times the Poseidon2 proof it replaced, and 10 times its
proving time. With 24 bits of grinding and 54 queries (used since 20 December) it is 398-400 KB.
Recursion over BLAKE2s proofs: see [Recursion with BLAKE2s](#recursion-with-blake2s).

[pq-zk/p3-transfer](pq-zk/p3-transfer) is the same relation as the old Poseidon2
one (same inputs, outputs, tree depth 32, balance, key image `H(kgi, leaf)`) with every hash a BLAKE2s-256
compression: tags in the salt, the rest in the personalization. The BLAKE2s AIR
([pq-zk/blake2s-air/src/rows.rs](pq-zk/blake2s-air/src/rows.rs)) takes half a round a row, 22 rows a hash, so the
table is 691 columns by 4,096 rows. The commitments and the transcript use BLAKE2s too
([prover.rs](pq-zk/p3-transfer/src/prover.rs)). Checked against the `blake2` crate; a transfer proves
and verifies, and a wrong root, a wrong key image, an unbalanced transfer, a changed message limb, round bit or
digest bit is refused.

The proof opens every column at each of its 58 queries, so its size follows the table's width. The first version
did a whole compression a row (12,621 columns, 3.9 MB); spreading each hash over 22 narrow rows cut that by 9 times,
and proving time stayed the same.

Measured on a 2019 laptop, 2 threads, 18 December 2026, before the Poseidon2 version was removed (last row: 20
December); all at 128 proven bits or more:

| transaction proof | columns | size | prove | verify |
|---|---|---|---|---|
| Poseidon2 (the earlier version, removed) | 244 | 261 KB | 0.22 s | 12 ms |
| BLAKE2s, a compression a row, Poseidon2 commitments | 12,621 | 3.9 MB | 2.9 s | 162 ms |
| BLAKE2s, a compression a row, no Poseidon | 12,621 | 3.9 MB | 2.4 s | 74 ms |
| BLAKE2s, a round a row, no Poseidon | 1,555 | 660 KB | 2.3 s | 12 ms |
| BLAKE2s, half a round a row, no Poseidon, 16 bits of grinding | 691 | 424 KB | 2.2 s | 11 ms |
| same, blowup 32, 42 queries, 24 grinding bits | 691 | 340 KB | 4.8 s | 10 ms |
| same, blowup 64, 38 queries | 691 | 327 KB | 7.7 s | 10 ms |
| **half a round a row, blowup 16, 24 bits of grinding, 54 queries, AVX2 hasher (what the PoC uses; 20 December)** | **691** | **397 KB** | **1.7 s** | **13.5 ms** |

Where the 424 KB goes: 300 KB of query openings (each about half table row and half Merkle path, since a BLAKE2s
digest is 32 bytes and a path about 16 levels), 72 KB of FRI folding, 49 KB of values at the random point.

What this does not cover:

- Recursion is where BLAKE2s costs most: a block proof must check each transaction proof's Merkle paths and
  transcript, 11,671 BLAKE2s compressions a transaction proof in the circuit
  ([recursion-block.txt](bench/results/recursion-block.txt)).
- A BLAKE2s AIR with 32-bit limbs and lookup tables in place of bits would be narrower again. Not built.

The Ethereum Foundation's Poseidon bounties broke the first reduced-round Poseidon2 instances on KoalaBear
([ePrint 2026/150](https://eprint.iacr.org/2026/150)), and its 2026 round moved to Poseidon1 with a full MDS matrix
([poseidon-initiative.info](https://www.poseidon-initiative.info/)). Poseidon1 on KoalaBear is the middle option:
still field-native, so the proof should stay near the Poseidon2 size, with more constraints than Poseidon2. Not yet
measured here.

## Recursion with BLAKE2s

Folding transaction proofs into block and day proofs needs a verifier of BLAKE2s proofs inside a STARK. Instead of
writing one, the PoC extends [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), which only knew
Poseidon2 and BLAKE3-style binary transcripts. The work is on the branch
[plowsof/Plonky3-recursion: blake2s-recursion](https://github.com/plowsof/Plonky3-recursion/tree/blake2s-recursion).

| step | what | state |
|---|---|---|
| 1 | a BLAKE2s compression table in the recursion circuit, and a BLAKE2s Merkle opening check | **done**: checked against the native hash and real openings |
| 2 | the native transcript in the circuit; the verifier and the PCS take any transcript; BLAKE2s Merkle checks in the recursive FRI verifier | **done**: a changed observation, grinding witness, sibling or salt is refused |
| 3 | a real migration proof verified in the circuit; several in one circuit; a Polyseed migration folded whole | **done**: segments and migration proof fold into one proof at 500 (276 GB), 1000 or 2500 rounds a segment, at blowup 16 |
| 4 | a BLAKE2s outer layer (the circuit's own proof); block proofs of transaction proofs | **done**; day proofs of 2, 4 and 8 block proofs (1.57 MB, 1.60 MB, 2.26 MB; bench/results/recursion-day.txt); monerod using them is not built |

The outer layer is BLAKE2s with no Poseidon: Merkle trees, transcript and challenges as in the transaction proofs,
24 bits of grinding, not hiding (it takes in only the inner proofs, which are). Two changes made it practical:
Merkle leaves and transcript words reach the BLAKE2s table as 16-bit limbs the table range-checks, instead of being
split into bits by the circuit (13.9 million ALU operations for a migration proof instead of 185.6 million), and the
BLAKE2s table proves one round a row (1,968 columns, 10 rows a compression) instead of a compression a row (12,504
columns). A proof opens every column at each query, so the narrow table made the outer proofs about a third of their
size, for 15-25% more memory; proving time stayed about the same up to 16 proofs and grew by a third at 42.

Measured on 32 threads ([recursion-migration.txt](bench/results/recursion-migration.txt),
[recursion-block.txt](bench/results/recursion-block.txt), [recursion-polyseed.txt](bench/results/recursion-polyseed.txt)):

| what is folded | inner proofs | outer blowup | proved in | checked in | outer proof | peak memory | with a compression a row |
|---|---|---|---|---|---|---|---|
| 1 migration proof | 5.71 MB | 8 | 15.7 + 35.6 s | 14 ms | 1,578,256 B | 121 GB | 4,911,287 B, 104 GB |
| 1 Polyseed segment proof (500 rounds) | 960 KB | 8 | 2.4 + 8.8 s | 13 ms | 1,523,594 B | 30 GB | not run |
| 9 Polyseed segment proofs (1000 rounds each) | 8.97 MB | 2 | 26.4 + 73.9 s | 33 ms | 4,914,870 B | 126 GB | not run |
| a Polyseed migration: 19 segments of 500 rounds at blowup 16 (the wallet's default until 23 December) + its migration proof | 24.6 MB | 2 | 90.1 + 273.8 s (another box: 54 older CPUs; [101.5 s](#migrations-on-a-gpu) on an EPYC 7443, 29.0 s with a GPU) | 67 ms | 5,275,196 B | 276 GB | not run |
| a Polyseed migration: 9 segments of 1000 rounds + its migration proof | 15.1 MB | 2 | 44.2 + 83.2 s | 32 ms | 4,991,705 B | 164 GB | not run |
| a Polyseed migration: 3 segments of 2500 rounds + its migration proof | 9.31 MB | 4 | 27.0 + 49.3 s | 21 ms | 2,652,147 B | 137 GB | not run |
| 1 transaction proof | 396 KB | 8 | 1.2 + 4.5 s | 12 ms | 1,487,227 B | 15 GB | 4,847,379 B, 13 GB |
| 16 transaction proofs | 6.4 MB | 4 | 20.5 + 45.6 s | 20 ms | 2,413,893 B | 123 GB | 7,188,328 B, 103 GB |
| 32 transaction proofs | 12.8 MB | 2 | 48.3 + 76.0 s | 29 ms | 4,529,912 B | 153 GB | not run |
| 42 transaction proofs (a block) | 16.7 MB | 2 | 66.6 + 170.2 s | 34 ms | 4,991,899 B | 253 GB | 16,224,951 B, 202 GB |

"Proved in" is preparing the outer prover, then proving; the circuit itself is built once for a shape. With a
compression a row, a block proof of 42 transaction proofs was no smaller than the proofs it folds; now it is 3.3
times smaller.

Each outer proof is bound to what it folds: its circuit exports a BLAKE2s digest of the inner proofs' public values
and preprocessed commitments as its statement, and its verifier is given that digest, computed from the block's
transactions (or the migrations). A changed statement is refused. The first measurements had no statement, so
their verifier did not learn which proofs were folded; binding it made the proofs 3-4% larger (59-164 KB) at the
same settings ([recursion-block.txt](bench/results/recursion-block.txt)).

### Block proofs: Poseidon2 against BLAKE2s

Before 20 December the block prover folded with Poseidon2 inside (pq-zk/p3-block, since removed). The PoC uses
BLAKE2s, for the reasons in [BLAKE2s against Poseidon2](#blake2s-against-poseidon2). Both are measured for the same
job, a block of 42 transaction proofs (1 in, 2 out), on rented 31-32 thread servers:

| | Poseidon2 inside (removed) | BLAKE2s, one circuit | BLAKE2s, folded as a tree |
|---|---|---|---|
| transaction proofs folded | 42, 261 KB each ([table](#blake2s-against-poseidon2)) | 42, 396 KB each (16.7 MB) | the same 42 |
| how they are folded | in pairs (42, 21, 11, 6, 3, 2, 1), small circuits kept between folds | all 42 in one circuit | in pairs or fours, level by level, circuits kept ([recursion-tree.txt](bench/results/recursion-tree.txt)) |
| block proof | 716-725 KB | 4,991,899 B | 1,625,232 B (fours), 1,575,086 B (pairs), 1,265,830 B (pairs at blowup 16) |
| time | 63.6 s of folding (pairs in parallel, 44 GB peak) or 109.6 s (one fold at a time, 14.5 GB peak), EPYC 9474F, 31 threads ([cpu-fold-cuts.txt](bench/results/cpu-fold-cuts.txt)); 38.0-39.9 s for the whole block on an EPYC 9654, 32 threads ([Times](#times)) | 66.6 s to prepare the prover and 170.2 s to prove, 32 threads ([recursion-block.txt](bench/results/recursion-block.txt)) | 1,291 s (fours, one fold at a time), 1,521 s (pairs, 11 at a time), 2,335 s (pairs at blowup 16), on a 2.2 GHz Xeon E7-8890 v4: not comparable with the one-circuit time |
| peak memory | 14.5-44 GB | 253 GB | 239 GB (fours, one at a time), 630 GB and 924 GB (pairs, 11 at a time) |
| proven bits | at least 128 ([Proven bits](#proven-bits-every-layer)) | 131 (128 with the 256-bit digests) | 131 (128 with the 256-bit digests) |

Every proof is bound to its statement, in all three. The one-circuit BLAKE2s block proof is about 7 times larger than
the Poseidon2 one. Part of that is the hash (the same transaction AIR is 244 columns with Poseidon2 and far wider
with BLAKE2s, [table](#blake2s-against-poseidon2)), and part is the shape. Folding as a tree closes the size gap to
1.8-2.3 times: a fold checks only two or four proofs, so its own proof stays near the fixed size of a STARK at 128
bits, about 1.3-1.6 MB here. It does not make proving faster: checking a BLAKE2s proof in a circuit costs about
35,000 BLAKE2s compressions (a Poseidon2 proof was cheap to check), so a tree of 42 proofs does about 20 such folds.
Running the folds of a level side by side hardly helped on that box and raised the peak memory. The tree and the
one circuit were not measured on the same box, so their times are not compared.

## Measured by role, on one machine

Everything below comes from one run of [bench/roles.sh](bench/roles.sh) on one rented server, so the times can be
compared with each other: AMD EPYC 7443 (24 cores, 48 threads, up to 4.0 GHz), 21 December 2026. The full log is
[roles.txt](bench/results/roles.txt). Nothing here is estimated; what was not run says so.

**Wallet user**

| | Monero today | PQ |
|---|---|---|
| make a 1 in, 2 out transaction | 41.0 ms (CLSAG16 + BP+, one thread) | proof in 0.27-0.30 s on 48 threads, 0.91-1.05 s on 2 threads; 0.55 GB peak |
| transaction proof | 1,507 B for the whole transaction | 397,481-403,881 B, plus 1,158 B of notes for 2 outputs |
| scan a transfer that is not yours | 92.6 us (derivation + 2 view tags) | 61.0 us (view tags + self view tags) |
| scan a transfer that pays you | - | 62.1 us (decapsulate, open, decrypt the address tag) |
| address | 95 characters | 1,765 characters |
| move legacy outputs to PQ (a migration proof) | - | 5.1-6.5 s and 5.4-8.8 GB for one proof of 1-2 outputs, 5.7 MB; 8 outputs in one proof 14.5 s, 23.1 GB, 5.76 MB; a Polyseed seed 107.5 s, 13.3 GB, 24.6 MB (its key derivation is in the proof; [5.3 GB since 23 December](#migrating-a-wallet)) |

Phones were not measured.

**Node operator**

| | Monero today | PQ |
|---|---|---|
| check a transaction | 9.0 ms (one thread) | 5.8-6.7 ms for the proof |
| check a block proof (42 transactions) | - | 29 ms (one circuit, 4,987,579 B) |
| check a day proof | - | 11 ms (2 blocks, 1,571,854 B), 15 ms (8 blocks, 2,245,939 B) |
| check through monerod (it runs pq-verify per proof) | - | 1,544 ms a proof, most of it starting the program |
| restart and check every stored proof again | - | 29.3 s for 16 migrations, 4 transfers and an aggregate |
| the regtest test with real proofs (migrations of every seed scheme, transfers, replays, tampering, rollback, restart) | - | all passed in 631 s, 28 GB peak; the block-proof step ran in a later run (next row) |
| a block proof through monerod (2 transfers; another box, EPYC 7402P, [block-profile.txt](bench/results/block-profile.txt)) | - | 1,508,475 B, made in 20.2 s, checked by monerod in 111 ms against a 152-byte pin made ahead of time; a replay refused; a block proof that covers 2 merged transfers takes their 398 + 403 KB proofs out of monerod's log |

The aggregate in the regtest test still uses SP1 (2 transfers and 1 migration, 783,684 B, made in 72.8 s, checked
by monerod in 12.6 s); BLAKE2s recursion is to replace it.

**Prover (anyone who folds proofs for a block or a day)**

| job | proof | made in | checked in | peak memory |
|---|---|---|---|---|
| a block of 42 transactions, one circuit | 4,987,579 B | 368 s (134 s building the circuit, 49 s preparing, 157 s proving) | 29 ms | 253 GB |
| the same block as a tree, groups of four | 1,625,328 B | 799 s | - | 252 GB |
| the same block as a tree, pairs at blowup 16 | 1,260,166 B | 1,866 s | - | 295 GB |
| 2 block proofs into a day proof | 1,571,854 B | 79 s | 11 ms | 115 GB |
| 8 block proofs into a day proof | 2,245,939 B | 283 s | 15 ms | 256 GB |
| one migration proof folded | 1,575,856 B | 99 s | 11 ms | 121 GB |
| a Polyseed migration folded whole (19 segments of 500 rounds and its migration proof) | 5,266,556 B | 608 s | 30 ms | 276 GB |

On the same machine the one-circuit block is about twice as fast as the tree of fours and five times as fast as the
tree of pairs; the trees give a proof 3-4 times smaller. Building a circuit depends only on the shape, so a prover
that keeps its circuits saves that part. A full day (720 blocks) was not run.

#### On a GPU

Block proofs with [pq-gpu-prover](https://github.com/plowsof/pq-gpu-prover) and without it, 22 December 2026: NVIDIA
RTX 3090 (24 GB) held to 225 W by its host (default 350 W), AMD EPYC 7443 on 23 threads, 503 GB of RAM. The CPU runs
were on another box of the same type, except the one of 71 transactions, which was on the GPU's box.

![Proving time by block size, CPU against GPU](bench/charts/block-time-gpu.png)

![Peak RAM by block size, CPU against GPU](bench/charts/block-memory-gpu.png)

| transactions in the block | CPU (Plonky3) | GPU | proof | GPU proof checked in | peak memory, CPU | peak memory, GPU |
|---|---|---|---|---|---|---|
| 8, one circuit | 9.3 s | 7.3 s | 4.80 MB | 38 ms | 40 GiB | 20 GiB |
| 42, one circuit | 95.7 s | **32.5 s** | 4.99 MB | 44 ms | 242 GiB | 79 GiB |
| 71, one circuit | 111.1 s | **40.2 s** | 6.15 MB | 56 ms | 313 GiB | 128 GiB |
| 142, two of 71 and a fold | not run | **103.0 s** | 6.06 MB | 51 ms | - | 128 GiB |
| 160, four of 40 and a fold | 478.6 s | 158.4 s | 5.04 MB | 43 ms | 238 GiB | 79 GiB |

- The times are for proving alone, one proof after another on one card. Running the circuits comes on top: 4.7 s at
  42 transactions; at 142, 7.9 s for each 71 and 2.0 s for the fold, which brings 103 s to about 121 s if nothing
  overlaps. Building a circuit and preparing its prover is paid once for each block size: 142 + 43 s at 42
  transactions, 242 + 72 s at 71.
- 71 is the most one proof holds: past that the BLAKE2s table outgrows 2^23 rows, the most KoalaBear allows at
  blowup 2. It costs little more than 42, whose table is the same size with 41% of its rows padding.
- RAM follows the size of one proof, not of the block, as the proofs are made one after another: 142 transactions
  need no more than 71. The card's own 24 GB is not counted.
- At 142 transactions a block the proof is 43 KB a transaction, against 119 KB at 42.
- These are runs of the recursion tests (tests/recursion.rs, `PQT_GPU=rebuild`), whose circuit packs 28 arithmetic
  operations a row (48 at 71 and 142).
- `pq-block-aggregate` packs 28 too since 23 December (14 before), and gets the same: 42 transactions in 32.3 s and
  79 GiB with the card, 98.9 s and 241 GiB without. For 8 transactions, at its blowup of 8, the card went from 33.3 s
  and 129 GiB to 11.5 s and 38 GiB; the CPU's 22.4 s and 112 GiB stayed, and the proof grew from 1.56 to 1.89 MB
  ([block-tool-packing.txt](bench/results/block-tool-packing.txt)).

The block's BLAKE2s table is 66 GB, 132 GB extended, and is never held whole, on the card or off it: the circuit
hands over 16 of its 1,968 columns (0.5 GB), and the card rebuilds the rest, a slice of columns at a time, whenever
the prover reads the table. For a table of this size its commitment and opening proof are byte for byte Plonky3's
(pq-gpu-prover's `rebuild_pcs`), and `PQT_GPU=rebuild-check` compares every quotient made on the card with the
CPU's. Of the 32.5 s, 10.5 s are the quotients, 7.8 s committing the tables, 6.1 s the openings and 4.2 s FRI. Every
number, and the logs: [results.md](https://github.com/plowsof/pq-gpu-prover/blob/main/docs/results.md),
[block-rebuild-3090.txt](https://github.com/plowsof/pq-gpu-prover/blob/main/bench/block-rebuild-3090.txt).

#### Migrations on a GPU

Folding migration proofs, 23 December 2026, same type of box, RTX 3090 at 225 W unless marked
([migration-fold-gpu.txt](bench/results/migration-fold-gpu.txt)). GB here is 10^9 bytes, as in the tables of
[Recursion](#recursion-with-blake2s).

| what is folded | outer blowup | CPU | GPU | peak RAM, CPU | peak RAM, GPU | folded proof |
|---|---|---|---|---|---|---|
| 1 spend-key migration (5.7 MB) | 8 | 23.0 s | **11.6 s** | 122 GB | **44 GB** | 1.94 MB |
| 8 spend-key migrations (45.7 MB) | 2 | 126.3 s | **48.7 s** | 371 GB | **183 GB** | 5.45 MB |
| a Polyseed migration, 19 segments of 500 rounds and its migration proof (24.6 MB) | 2 | 101.5 s | **29.0 s** (300 W) | 276 GB | **99 GB** | 5.28 MB |

- The times are for proving alone. Building and preparing the circuit comes on top, on the CPU: 48 s for one
  migration, 436 s for eight, 277 s for the Polyseed one.
- **Long sums need more steps a row.** The card rebuilds the BLAKE2s table only while it is the tallest. A migration
  proof's wide tables make long sums, which the arithmetic table takes in one lane, 2 steps a row by default. That
  made it as tall: one migration then took 39.8 s and 162 GB with the card, and eight ran out of memory at 503 GB. At
  4 steps a row for one migration and 8 for eight (`PQM_HORNER`), it is half as tall.
- On a CPU the setting does not help a single migration: 14 operations and 2 steps a row take 23.2 s and 121 GB, with
  a smaller proof (1.57 MB). For eight, at 32 operations a row, it went from 166.7 s and 459 GB to 126.3 s and 371 GB.

#### Less memory on a CPU

Without a card, 23 December 2026, EPYC 7443, 23 threads ([cpu-memory.txt](bench/results/cpu-memory.txt)):

| block proof | peak RAM | proved in | proof |
|---|---|---|---|
| 42 transactions, as before | 241 GiB | 98.9 s | 4.99 MB |
| 42, the BLAKE2s table made once | **206 GiB** | 98.2 s | 4.98 MB |
| 42, as two proofs of 21 and a fold, the table made once | **103 GiB** | 135.2 s | 4.92 MB |
| 71, as before (another box of the same type) | 313 GiB | 111.1 s | 6.14 MB |
| 71, the table made once | **252 GiB** | 112.1 s | 6.13 MB |

- **The table made once** is what `pq-block-aggregate` now does without a card. The circuit hands over 16 of the
  table's 1,968 columns and the rest are made where the table is committed, so it is not held as the trace as well.
  The proofs are the same kind and size, and the time does not change. `PQ_WHOLE_TRACE=1` turns it off.
- **Splitting** needs no new proof system, but only the recursion test does it so far (`PQT_BLOCKS=2 PQT_TRANSFERS=21
  PQT_DAY_LOG_BLOWUP=1 PQT_ALU_LANES=28 PQT_TABLE_ONCE=1`): `pq-block-aggregate` does not split a block into a fold, and monerod does not take one.
- **Never extending the table whole** on a CPU, as the card does, saves more in one proof but was far too slow: 8
  transactions took 24.0 GiB and 127 s with the card's code built for the CPU, against 39.5 GiB and 9.7 s as before.

#### Earlier GPU runs

An earlier version, which sent the whole table through the card in slices, took 70.0 s on an RTX 5080 against 136.6
s on its box's 48 threads. It also made day proofs, of block proofs that cover one transaction each: 23.4 s against
41.4 s for 2 of them, 59.4 s against 113.1 s for 8 ([block-gpu-5080.txt](bench/results/block-gpu-5080.txt)).

Where proving time goes ([block-profile.txt](bench/results/block-profile.txt), EPYC 7402P, Plonky3's own timers):
for a block of 16 transactions, 35.2 of the 45.2 s of proving are the low-degree extension (the DFTs of every
table), 9.4 s the constraint quotient, and under 1 s each the Merkle trees, the openings and FRI. Hashing with
BLAKE2s is not where the time goes; the DFTs are.

**Faster DFTs: CPU against GPU.** The same 16-transaction block on one rented server, an AMD EPYC 9654 (Zen 4,
AVX-512, 48 threads) with an NVIDIA RTX 6000 Ada ([block-dft-gpu.txt](bench/results/block-dft-gpu.txt)):

| how the DFTs run | block proof made in | peak memory |
|---|---|---|
| Radix2DitParallel (the default), built for AVX2 | 24.2 s (first run), 34.7 s (last run) | 83 GB |
| the same, built for AVX-512 | 23.9 s, 34.8 s | 83 GB |
| Radix2DFTSmallBatch | 26.2-26.4 s | 95 GB |
| Radix2Bowers | 34.4-34.5 s | 84 GB |
| Radix2Dit | 39.2-39.4 s | 83 GB |
| RecursiveDft | killed past the server's 113 GB | - |
| coset LDEs on the GPU (pq-gpu-lde), the rest on the CPU | 29.7-31.2 s | 95-99 GB |
| for scale: Radix2DitParallel, AVX2, on the EPYC 7402P (Zen 2) | 50.0 s | 83 GB |

The same setting took 24.2 s at the start of the series and 34.7 s at the end, so differences under about 40% are
not resolved by this run. Within that: AVX-512 makes no measurable difference, no other DFT beats the default, and
the GPU gives the same proof (its LDEs equal the CPU's, checked on the card) in no less time, with more memory: the
matrices go to the card and back for each LDE. The decision then was to keep the block prover on the CPU, with
Radix2DitParallel and the AVX2 build; a newer CPU helps (Zen 4 against Zen 2: 24-35 s against 50 s). **Since 22
December: a GPU when there is one.** pq-gpu-prover keeps each extension on the card for its Merkle tree and streams
the tables too big for the card, or rebuilds them there, and proves the 42-transaction block in a third of the CPU's time
([on a GPU](#on-a-gpu)); without a GPU the CPU path is unchanged and gives the same proofs.

## Roadmap

In order:

1. **Faster block proofs**, in order, each measured on one machine before and after: keep each block size's circuit
   and prepared prover between blocks (236 of the 460 s of a 42-transaction block are building and preparing them);
   fewer cells to transform, which is what the DFTs cost: fewer BLAKE2s compressions for each transaction proof
   checked (fewer queries in the transaction proofs, narrower rows); then a narrower BLAKE2s table for a smaller
   block proof. On a GPU proving takes a third of the CPU's time ([on a GPU](#on-a-gpu)); what stays on the CPU
   there is the arithmetic table's constraints and building the traces. For less memory on a CPU:
   `pq-block-aggregate` splitting a block and folding the halves ([less memory](#less-memory-on-a-cpu)).
2. **Recursion:** a whole day (720 blocks) folded as a tree of block proofs (the tree code is built and measured on 42
   transaction proofs; 8 block proofs in one circuit took 255 GB);
   nodes send each other block proofs, so that a new node needs no transaction proofs (built, tested with 2 transfers);
   next, day proofs in the same way, for the chain growth that is left out above. SP1 then goes from the repository.
3. **Smaller block proofs:** the BLAKE2s table and the circuit's ALU table set most of an outer proof's size; a
   second, smaller outer layer is not tried.
4. **Benchmarks by role:** done for the wallet, the node and the prover ([above](#measured-by-role-on-one-machine)); relay
   traffic is still the simulation.
5. **Folding the new Polyseed proofs:** at blowup 8 each proof costs the folding circuit more hashing: a segment 30,571
   BLAKE2s compressions instead of 24,442, a migration proof 149,322 instead of 98,759. The whole migration is not
   folded again yet.
6. **The turnstile:** FCMP++/Carrot outputs ([the turnstile](#the-turnstile)). The supply check, the closing height, and
   round amounts with a rule for them are built.
7. **Later:** the wallet's ciphertext once per internal transaction; MIKE in place of X-Wing if it holds up; SPHINCS+
   spend authorization and multisig in the STARK; a bridge from FCMP++ on 383-bit curves (for the case where it forks
   first; see question 6).

## Decisions and the data behind them

What the PoC uses, what else was measured, and why. Every figure is from a run in [bench/results](bench/results/).

| decision | chosen | measured against | why |
|---|---|---|---|
| hash in the proofs | BLAKE2s everywhere, no Poseidon | Poseidon2: a transaction proof of 261 KB in 0.22 s against 397 KB in 1.7 s for BLAKE2s (laptop, 2 threads; [table](#blake2s-against-poseidon2)) | Poseidon2 has a short and active cryptanalysis record (the reduced-round KoalaBear instances of the Ethereum Foundation's bounties were broken, ePrint 2026/150); BLAKE2 (2012, from the SHA-3 finalist BLAKE) has more than a decade of it. The price is 1.5 times the size and about 8 times the proving time |
| BLAKE2s table layout | half a round a row: 691 columns, 22 rows a hash | a compression a row: 12,621 columns, 3.9 MB; a round a row: 1,555 columns, 660 KB | the proof opens every column at each query, so a narrower table is a smaller proof; proving time stayed about the same |
| challenge field | KoalaBear, degree-8 extension (about 2^248) | degree 4 (about 2^124): the same query counts prove only 67 to 83 bits ([soundness.txt](bench/results/soundness.txt)) | 128 bits *proven* needs the commit term of the bound small, which needs the large field |
| soundness bound | proven (BCIKS20, Johnson regime): 131 bits | the conjectured capacity bound, refuted in ePrint 2025/2046 and 2026/782 | no security level that rests on a refuted conjecture |
| blowup and grinding | blowup 16, grinding 24, 54 queries | blowup 16 / grinding 16: 420 KB, 1.4 s. Blowup 16 / grinding 28: 386 KB, 9.4 s. Blowup 64 / grinding 16: 328 KB, 4.9 s, 2.2 GB of RAM ([transfer-pow28.txt](bench/results/transfer-pow28.txt)) | 24 bits cost 0.8 s on average for 6% less proof; 28 bits cost 17 s on average for 3% more. Blowup 64 is 17% smaller but needs 4 times the RAM, too much for a phone or small laptop (blowup 16: 0.55 GB) |
| migration prover | our BLAKE2s STARK | SP1: 790-805 KB a proof, 3 min and 27 GB on 44 threads, not zero-knowledge, Poseidon2 inside ([round8-full.txt](bench/results/round8-full.txt)). Ours: 5.7 MB, 6-8 s, 5-9 GB ([e2e-polyseed-bundle.txt](bench/results/e2e-polyseed-bundle.txt)) | no Poseidon, zero-knowledge, and 178 s against 6-8 s (on different servers, 44 and 32 threads); the larger proof matters little for a one-time migration, and the recursion is meant to fold it |
| Polyseed (10,000 PBKDF2 rounds) | segment proofs of 500 rounds, chained by BLAKE2s commitments, at blowup 8 | one proof: 158 GB of RAM. Blowup 16: 500 rounds 10.0 GB a segment, 250 rounds 7.2 GB and 45.3 MB in all. Blowup 8, 1,000 rounds: 9.1 GB, 21.7 MB ([polyseed-memory.txt](bench/results/polyseed-memory.txt)) | 5.3 GB fits a computer with 8 GB; 33.5 MB of proofs matter little for a one-off |
| transcript sampling | 24 bytes reduced mod p, no rejection | rejection sampling, as Plonky3's default | the recursive verifier needs a fixed shape; the bias is about 2^-160 |
| block prover hardware | a GPU when there is one (pq-gpu-prover), else the CPU: Radix2DitParallel, AVX2 build | the 42-transaction block: 32.5 s and 79 GiB on an RTX 3090 against 95.7 s and 242 GiB on an EPYC 7443 ([on a GPU](#on-a-gpu)). Earlier: GPU coset LDEs alone (RTX 6000 Ada): 29.7-31.2 s against 23.9-34.8 s on the CPU for 16 transactions; AVX-512: no measurable difference; four other DFTs: none faster ([block-dft-gpu.txt](bench/results/block-dft-gpu.txt)) | the DFTs are 78% of CPU proving; moving them alone to a GPU cost as much in copies as it saved, and keeping each extension on the card for its Merkle tree, with the BLAKE2s table rebuilt on the card from its inputs, cuts proving time to a third |
| recursion | extend Plonky3-recursion with BLAKE2s | writing our own verifier circuit | reuses a maintained verifier; the changes are on a public branch |
| key exchange | X-Wing (ML-KEM-768 + X25519) | ML-KEM-512 and -1024 ([notes.txt](bench/results/notes.txt)): notes of 856 and 1,656 B against 1,176 B | X-Wing is a published combiner at NIST level 3, and stays safe if either half breaks. MIKE, the sketch's choice, is not tried yet (question 1) |
| view tags | from the whole X-Wing secret | from X25519 alone, as Jamtis-383 does with its curve secret | tevador's review: a quantum attacker who solves X25519 would find a wallet's outputs. Scanning a transaction that is not yours takes 65 µs ([notes.txt](bench/results/notes.txt)) |
| key image | `H(kgi, leaf)`, not bound to the position | bound to the position | the #167 sketch, so transactions can be chained; output secrets are bound to the input context against the burning bug (question 2) |
| address indices | RFC 9562 UUIDs as in Jamtis-383's appendix B | plain counters | interoperability with Jamtis wallets |

## Questions

Each question lists the data the PoC has for it so far.

1. **Key exchange.** Is X448 + MIKE the intended pair, or would a KEM (ML-KEM, as X-Wing) be acceptable with its
   costs: about 1.1 KB a transaction on chain and 1,765-character addresses?
   *Data:* notes of a 2-output transfer are 1,158 B, addresses 1,765 characters; making the notes takes 114 µs,
   scanning a transfer that is not yours 65 µs, one that pays you 91 µs ([notes.txt](bench/results/notes.txt)).
   No MIKE measurements: it is not built here.
2. **Key image.** Now `H(kgi, leaf)` as in the sketch, with the output secrets bound to the input context. Is that
   enough against the burning bug, or should nodes also refuse a leaf that is already in the tree?
   *Data:* the full regtest test shows a repeated transfer refused for its used key image, and a changed note
   refused. No measurement of what a duplicate-leaf check would cost a node.
3. **Spend authorization.** Is SPHINCS+ inside the STARK the priority for the next step, ahead of the single running
   proof?
   *Data:* none yet; SPHINCS+ is not built in the STARK.
4. **Hash.** The PoC now uses BLAKE2s, with no Poseidon in any proof monerod checks: 398-400 KB a transaction
   proof against 261 KB for Poseidon2. Is BLAKE3 (7 rounds instead of 10, and already in Plonky3-recursion)
   acceptable in its place for the folds?
   *Data:* a transaction proof costs the block-proof circuit 11,671 BLAKE2s compressions; a block's 42 fold into
   a 4.99 MB proof in 237 s on 32 threads ([recursion-block.txt](bench/results/recursion-block.txt)). BLAKE3 in the same place
   is not measured.
5. **Hash width.** The sketch has 248-bit digests; the PoC now uses 256-bit BLAKE2s digests, 128 bits of
   classical collision resistance. Is that enough, or should digests be wider?
   *Data:* 256-bit digests give 128 bits against collisions, which caps every layer at 128 bits. Wider digests are
   not measured; each Merkle path in a proof would grow with them.
6. **Order of forks.** If FCMP++ with Jamtis-383 comes first, the turnstile has to prove Helios-383 outputs instead
   of today's Ed25519 ones. Is that the order to plan for?
   *Data:* FCMP++'s membership proof on Helios-383 and Selene-383 is built: 11,232 B at 6 layers, 1.93 times
   today's curves ([fcmp383.txt](bench/results/fcmp383.txt)). A migration from Helios-383 outputs is not built.
7. **Polyseed's jamtis flag.** The migration proves legacy Polyseed wallets (`sk_spend = reduce(s_m)`). Should it
   refuse seeds with the jamtis flag set? A Jamtis-383 wallet would need its own migration later, proving
   `s_m → k_ps, k_gi` and its key images on Helios-383 inside the STARK.
   *Data:* tevador's appendix C mnemonics decode with the flag set, and the migration's PBKDF2 gives their s_m
   (a test in [kdf.rs](pq-zk/relation/src/kdf.rs)). The migration today does not look at the flag.

The main figures on one page: [BENCHMARKS.md](BENCHMARKS.md). The raw results are in [bench/results/](bench/results/).
