# Post-Quantum Monero / Monero Proof Of Knowledge Of Seed

Migration PoC: done. Post-quantum payment protocol: WIP.

**TL;DR:** Seed phrase created with the default Monero wallet isn't quantum-safe. Move your funds now.

Protection of seed phrase against a quantum adversary, by key derivation scheme (equation 8):
- `ledger` with 24 words: at most 128 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Ledger hardware wallet
- `trezor` with 24 words: at most 128 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Trezor hardware wallet
- `trezor` with 33 words of Shamir backup: at most 128 bits, HMAC-SHA512, used by Trezor hardware wallet
- `wallet2_electrum_hashed` with 25 words: at most 128 bits, Keccak256
- `cake` with 24 words: at most 128 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Cake wallet
- `trezor` with 18 words: at most 108 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Trezor hardware wallet
- `polyseed` with 16 words: at most 89 bits, PBKDF2-HMAC-SHA256 with 10000 rounds, used by Feather wallet, and by monero-wallet-cli and monero-wallet-rpc on master
- `trezor` with 12 words: at most 76 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Trezor hardware wallet
- `cake` with 12 words: at most 76 bits, PBKDF2-HMAC-SHA512 with 2048 rounds, used by Cake wallet
- `trezor` with 20 words of Shamir backup: at most 68 bits, HMAC-SHA512, used by Trezor hardware wallet
- `mymonero` with 13 words: at most 64 bits, Keccak256, used by MyMonero wallet
- `wallet2_electrum` with 25 words: none, used by released monero-wallet-cli, monero-wallet-gui, monero-wallet-rpc, and on master with `--use-legacy-seed`

TODO:
1. Patch monero default wallet.
2. Pick any post-quantum proving system for equations of migration proof.
3. Pick any post-quantum primitives for payment protocol.
4. Formal proofs for all properties of migration proof.
5. Post-quantum payment protocol.

# MigrationProof

**Public inputs**
- `legacy_state`: the whole state (a `LegacyState`), reproduced by everyone from the chain.
- `I`: the legacy key image of the output being migrated.
- The new output: its `pq_owner_commitment` and its `pq_amount_commitment`.
- The migration path: 1, 2 or 3 (see Migration paths).

**Private inputs**
- `j`: the position of the output in `legacy_state.outputs`. Write `L = legacy_state.outputs[j]`.
- `x`: the output's secret key.
- `a`: the amount.
- `z`: the commitment mask.
- `pq_amount_randomness`: the randomness of the new amount commitment.
- `sk_view`: the view secret key.
- `tx_key_used`, `tx_aux_key_used`: which key of `L` is `R` in equation 5: `tx_key_used` picks 5a, `tx_aux_key_used` picks 5b. Exactly one is set.
- `s`: the secret behind the spend key of the address that was paid.
- `seed_derived_bytes`, `sk_spend`, and the subaddress index `major`, `minor`.
- `scheme`: the key derivation scheme, which picks the alternative of equation 8.

**Consensus verification of spent output**
1. Membership: `L = legacy_state.outputs[j]`.
2. Ownership: `L.owner_commitment = x·G`.
3. Key image: `I = x·Hp(L.owner_commitment)`.
4. Amount, by which flag of `L` is set:
   - 4a, `open_amount_valid`:
     - `a = L.open_amount`
   - 4b, `amount_commitment_valid`:
     - `L.amount_commitment = z·G + a·H`

**wallet2 scanning of new output**

5. Shared scalar, by which flags are set:
   - 5a, `tx_key_used` and `L.tx_key_valid`:
     - 5a.1: `R = L.tx_key`
     - 5a.2: `D = 8·sk_view·R`
     - 5a.3: `k = Hs(D ‖ L.index)`
   - 5b, `tx_aux_key_used` and `L.tx_aux_key_valid`:
     - 5b.1: `R = L.tx_aux_key`
     - 5b.2: `D = 8·sk_view·R`
     - 5b.3: `k = Hs(D ‖ L.index)`
6. Output secret key: `x = k + s`.
7. Hidden amount, by which flag of `L` is set:
   - 7a, `encrypted_amount_valid`:
     - 7a.1: `a = L.encrypted_amount XOR first8(Keccak("amount" ‖ k))`
     - 7a.2: `z = Hs("commitment_mask" ‖ k)`
   - 7b, `encrypted_mask_and_amount_long_valid`:
     - 7b.1: `z = L.encrypted_mask_long − Hs(k)`
     - 7b.2: `a = L.encrypted_amount_long − Hs(Hs(k))`

**wallet2 compatible key derivation**

8. Keys from `seed_derived_bytes`, by `scheme`:
   - 8a, `wallet2_electrum` (no hash between `seed_derived_bytes` and `sk_spend`; refused on path 3):
     - 8a.1: `sk_spend = reduce(seed_derived_bytes)`, `seed_derived_bytes` is 32 bytes
     - 8a.2: `sk_view = reduce(Keccak256(sk_spend))`
   - 8b, `ledger` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8b.1: `sk_spend = reduce(Keccak256(seed_derived_bytes))`, `seed_derived_bytes` is 32 bytes
     - 8b.2: `sk_view = reduce(Keccak256(sk_spend))`
   - 8c, `mymonero` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8c.1: `sk_spend = reduce(Keccak256(seed_derived_bytes))`, `seed_derived_bytes` is 16 bytes
     - 8c.2: `sk_view = reduce(Keccak256(Keccak256(seed_derived_bytes)))`
   - 8d, `trezor` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8d.1: `sk_spend = reduce(first 32 bytes of SHA512(seed_derived_bytes))`, `seed_derived_bytes` is 192 bytes
     - 8d.2: `sk_view = reduce(Keccak256(sk_spend))`
   - 8e, `polyseed` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8e.1: `sk_spend = reduce(PBKDF2-HMAC-SHA256(p, salt, 10000))`, `seed_derived_bytes` is `p ‖ salt`, 32 bytes each
     - 8e.2: `sk_view = reduce(Keccak256(sk_spend))`
   - 8f, `wallet2_electrum_hashed` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8f.1: `sk_spend = reduce(Keccak256(seed_derived_bytes))`, `seed_derived_bytes` is 32 bytes
     - 8f.2: `sk_view = reduce(Keccak256(sk_spend))`
   - 8g, `cake` (a hash between `seed_derived_bytes` and `sk_spend`):
     - 8g.1: `sk_spend = reduce(k)`, `k = first 32 bytes of HMAC-SHA512(c_par, compressed(k_par * G) ‖ 00000000) + k_par mod n`, `G` and `n` of secp256k1, the big-endian bytes of `k` read as little-endian, `seed_derived_bytes` is `k_par ‖ c_par`, 32 bytes each
     - 8g.2: `sk_view = reduce(Keccak256(sk_spend))`
9. Subaddress scalar, by `(major, minor)`:
   - 9a, `(major, minor) = (0, 0)`:
     - `m = 0`
   - 9b, otherwise:
     - `m = Hs("SubAddr\0" ‖ sk_view ‖ major ‖ minor)`
10. Address secret: `s = sk_spend + m`.

**New with the migration**

11. New output: `pq_amount_commitment = commit(a, pq_amount_randomness)`.

**Migration paths**
- **Path 1, consensus only:** equations 1 to 4 and 11. Doesn't pin a hidden amount, doesn't protect ownership.
- **Path 2, adds scanning:** equations 5 and 7. Pins the amount, doesn't protect ownership. Equation 6 can be left out here, since with a free `s` it holds for any `x`.
- **Path 3, adds key derivation:** equations 6, 8, 9 and 10. Pins the amount and protects ownership. Every scheme of equation 8 that path 3 accepts has a hash between `seed_derived_bytes` and `sk_spend`.

**Properties definition**

- **completeness:** it's about ability for any spendable output of hf16 before DL assumption is broken to produce "witness" for such equations and therefore generate any proof for such equations (PQ)
- **supply-conservation:** it's about uniqueness of PQ amount and legacy output key image for every legacy output (PQ)
- **ownership-protection:** it's about inability to generate or mutate path 3 proof without knowledge of key derivation seed (PQ), path 2 - sk_spend and sk_view for (DL), path 1 - sk_spend (DL)
- **soundness:** it's about ability to extract from any proof witness that satisfies relation/equations (PQ)
- **zero-knowledge:** it's about ability to simulate such proof without knowing witness (PQ)
- **pq-key-image-unlinkability:** it's about inability to link PQ key image to its PQ output (PQ)
- **pq-key-image-uniqueness:** it's about inability to produce 2nd key image for any PQ output (PQ)
- **pq-amount-commitment-binding:** it's about inability to find 2 openings for any PQ commitment (PQ)
- **pq-amount-commitment-hiding:** it's about ability, for any amount, to reach every commitment value by the choice of randomness alone (PQ)

# migration_status

Anyone can ask it for any `I`. With the status it gives: for waiting, the seconds left and the new output it will get; for migrated, the new output it got.

- **spent:** `I` is in `legacy_state.used_key_images`. Nothing moves it.
- **not migrated:** no migration of `I` is merged.
  - a path 3 migration of `I` is merged → **migrated**
  - a path 1 or path 2 migration of `I` is merged → **waiting**
- **waiting:** a path 1 or path 2 migration of `I` is merged, and its new output is not made yet.
  - a time update reaches its merge time plus `MigrationConfig::delay` → **migrated**, with its new output
  - a path 3 migration of `I` is merged → **migrated**, with that one's new output; the waiting one gets none
  - another path 1 or path 2 migration of `I` is refused
- **migrated:** `I` has its new output. Any further migration of `I` is refused.

A rollback of a merge takes back the moves that merge made.
