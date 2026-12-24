#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>

namespace PQHF16
{

// a sum of amounts: Monero has made more than 2^64 atomic units, so 64 bits are not enough
typedef boost::multiprecision::uint128_t Coins;

// legacy (hf16) side

struct LegacyOwnersCommitment
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyAmountCommitment
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyKeyImage
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyScalar
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyTxKey
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyKeyDerivation
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacySeedDerived
{
  std::vector<std::uint8_t> bytes;
};

struct LegacyEncryptedAmount
{
  std::array<std::uint8_t, 8> bytes;
};

struct LegacyEncryptedMaskLong
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyEncryptedAmountLong
{
  std::array<std::uint8_t, 32> bytes;
};

struct LegacyOwnedOutput
{
  LegacyOwnersCommitment owner_commitment;

  LegacyAmountCommitment amount_commitment;
  bool amount_commitment_valid;

  std::uint64_t open_amount;
  bool open_amount_valid;

  LegacyTxKey tx_key;
  bool tx_key_valid;

  LegacyTxKey tx_aux_key;
  bool tx_aux_key_valid;

  std::uint64_t index;

  LegacyEncryptedAmount encrypted_amount;
  bool encrypted_amount_valid;

  LegacyEncryptedMaskLong encrypted_mask_long;
  LegacyEncryptedAmountLong encrypted_amount_long;
  bool encrypted_mask_and_amount_long_valid;
};

struct LegacyState
{
  std::vector<LegacyOwnedOutput> outputs;
  std::vector<LegacyKeyImage> used_key_images;

  // every coin made so far: what the blocks paid their miners, less the fees of their transactions
  Coins supply;
};

// post-quantum side: the layouts are undefined for now, each is plain bytes

struct PQOwnersCommitment
{
  std::vector<std::uint8_t> bytes;
};

struct PQAmountCommitment
{
  std::vector<std::uint8_t> bytes;
};

struct PQNote
{
  std::vector<std::uint8_t> bytes;
};

struct PQKeyImage
{
  std::vector<std::uint8_t> bytes;
};

struct PQAmountRandomness
{
  std::vector<std::uint8_t> bytes;
};

struct PQOwnedOutput
{
  PQOwnersCommitment owner_commitment;
  PQAmountCommitment amount_commitment;
  PQNote note;
};

enum class PQTransactionType : std::uint8_t
{
  legacy_mint,
  transfer
};

// the special mint for a migrated legacy output: one output, no input
struct PQLegacyMintTransaction
{
  PQOwnedOutput output;
};

// a post-quantum payment: spends PQ outputs, named only by their PQ key images, and makes new PQ outputs. The
// proof (a STARK) shows, without saying which outputs are spent: each spent output is in the PQ output tree, the
// spender knows its secrets, its key image is the one given, and the amounts in equal the amounts out plus the fee.
struct PQTransferTransaction
{
  std::vector<PQKeyImage> key_images;
  std::vector<PQOwnedOutput> outputs;
  std::uint64_t fee;
  std::vector<std::uint8_t> proof;
};

// one transaction of the post-quantum state: its type, and the field of that type
struct PQTransaction
{
  PQTransactionType type;
  PQLegacyMintTransaction legacy_mint;
  PQTransferTransaction transfer;
};

struct PQState
{
  std::vector<PQOwnedOutput> outputs;
  std::vector<PQKeyImage> used_key_images;

  // merge id -> the transactions applied in that merge; the merge id is the position in this list
  std::vector<std::vector<PQTransaction>> applied_transactions;

  // how many legacy mint transactions are in applied_transactions
  std::uint64_t legacy_mint_count;
};

enum class MigrationPath : std::uint8_t
{
  spend_key,
  spend_key_and_view_key,
  seed
};

enum class KeyDerivationScheme : std::uint8_t
{
  wallet2_electrum,
  ledger,
  mymonero,
  trezor,
  polyseed,
  wallet2_electrum_hashed,
  cake
};

// the same key image
bool legacy_key_image_equal(
  const LegacyKeyImage& a,
  const LegacyKeyImage& b
);

// 1. Membership: L = legacy_state.outputs[j]
bool equation_1_membership(
  const LegacyState& legacy_state,
  std::uint64_t j,
  LegacyOwnedOutput& L
);

// 2. Ownership: L.owner_commitment = x·G
bool equation_2_ownership(
  const LegacyOwnersCommitment& owner_commitment,
  const LegacyScalar& x
);

// 3. Key image: I = x·Hp(L.owner_commitment)
bool equation_3_key_image(
  const LegacyKeyImage& I,
  const LegacyScalar& x,
  const LegacyOwnersCommitment& owner_commitment
);

// 4a. Amount, open: a = L.open_amount
bool equation_4a_amount_open(
  std::uint64_t a,
  std::uint64_t open_amount
);

// 4b. Amount, hidden: L.amount_commitment = z·G + a·H
bool equation_4b_amount_hidden(
  const LegacyAmountCommitment& amount_commitment,
  const LegacyScalar& z,
  std::uint64_t a
);

// 5a.1. Shared scalar, by the transaction key: R = L.tx_key
void equation_5a_1_tx_key(
  const LegacyTxKey& tx_key,
  LegacyTxKey& R
);

// 5a.2. Shared scalar, by the transaction key: D = 8·sk_view·R; false when R is not a point
bool equation_5a_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
);

// 5a.3. Shared scalar, by the transaction key: k = Hs(D ‖ L.index)
void equation_5a_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
);

// 5b.1. Shared scalar, by the additional key: R = L.tx_aux_key
void equation_5b_1_tx_aux_key(
  const LegacyTxKey& tx_aux_key,
  LegacyTxKey& R
);

// 5b.2. Shared scalar, by the additional key: D = 8·sk_view·R; false when R is not a point
bool equation_5b_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
);

// 5b.3. Shared scalar, by the additional key: k = Hs(D ‖ L.index)
void equation_5b_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
);

// 6. Output secret key: x = k + s
bool equation_6_output_secret_key(
  const LegacyScalar& x,
  const LegacyScalar& k,
  const LegacyScalar& s
);

// 7a.1. Hidden amount, 8-byte form: a = L.encrypted_amount XOR first8(Keccak("amount" ‖ k))
bool equation_7a_1_amount(
  std::uint64_t a,
  const LegacyEncryptedAmount& encrypted_amount,
  const LegacyScalar& k
);

// 7a.2. Hidden amount, 8-byte form: z = Hs("commitment_mask" ‖ k)
bool equation_7a_2_mask(
  const LegacyScalar& z,
  const LegacyScalar& k
);

// 7b.1. Hidden amount, long form: z = L.encrypted_mask_long − Hs(k)
bool equation_7b_1_mask(
  const LegacyScalar& z,
  const LegacyEncryptedMaskLong& encrypted_mask_long,
  const LegacyScalar& k
);

// 7b.2. Hidden amount, long form: a = L.encrypted_amount_long − Hs(Hs(k))
bool equation_7b_2_amount(
  std::uint64_t a,
  const LegacyEncryptedAmountLong& encrypted_amount_long,
  const LegacyScalar& k
);

// 8a.1. Keys from seed_derived_bytes, scheme wallet2_electrum: sk_spend = reduce(seed_derived_bytes)
bool equation_8a_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8a.2. Keys from seed_derived_bytes, scheme wallet2_electrum: sk_view = reduce(Keccak256(sk_spend))
bool equation_8a_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 8b.1. Keys from seed_derived_bytes, scheme ledger: sk_spend = reduce(Keccak256(seed_derived_bytes))
bool equation_8b_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8b.2. Keys from seed_derived_bytes, scheme ledger: sk_view = reduce(Keccak256(sk_spend))
bool equation_8b_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 8c.1. Keys from seed_derived_bytes, scheme mymonero: sk_spend = reduce(Keccak256(seed_derived_bytes))
bool equation_8c_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8c.2. Keys from seed_derived_bytes, scheme mymonero: sk_view = reduce(Keccak256(Keccak256(seed_derived_bytes)))
bool equation_8c_2_view_key(
  const LegacyScalar& sk_view,
  const LegacySeedDerived& seed_derived_bytes
);

// 8d.1. Keys from seed_derived_bytes, scheme trezor: sk_spend = reduce(first 32 bytes of SHA512(seed_derived_bytes))
bool equation_8d_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8d.2. Keys from seed_derived_bytes, scheme trezor: sk_view = reduce(Keccak256(sk_spend))
bool equation_8d_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 8e.1. Keys from seed_derived_bytes, scheme polyseed: sk_spend = reduce(PBKDF2-HMAC-SHA256(first 32 bytes of seed_derived_bytes, last 32 bytes of seed_derived_bytes, 10000))
bool equation_8e_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8e.2. Keys from seed_derived_bytes, scheme polyseed: sk_view = reduce(Keccak256(sk_spend))
bool equation_8e_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 8f.1. Keys from seed_derived_bytes, scheme wallet2_electrum_hashed: sk_spend = reduce(Keccak256(seed_derived_bytes))
bool equation_8f_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8f.2. Keys from seed_derived_bytes, scheme wallet2_electrum_hashed: sk_view = reduce(Keccak256(sk_spend))
bool equation_8f_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 8g.1. Keys from seed_derived_bytes, scheme cake: sk_spend = reduce(k), k = first 32 bytes of HMAC-SHA512(c_par, compressed(k_par * G) || 00000000) + k_par mod n, on secp256k1
bool equation_8g_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
);

// 8g.2. Keys from seed_derived_bytes, scheme cake: sk_view = reduce(Keccak256(sk_spend))
bool equation_8g_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
);

// 9a. Subaddress scalar, main address: m = 0
void equation_9a_subaddress_scalar_main(
  LegacyScalar& m
);

// 9b. Subaddress scalar, subaddress: m = Hs("SubAddr\0" ‖ sk_view ‖ major ‖ minor)
void equation_9b_subaddress_scalar(
  const LegacyScalar& sk_view,
  std::uint32_t major,
  std::uint32_t minor,
  LegacyScalar& m
);

// 10. Address secret: s = sk_spend + m
bool equation_10_address_secret(
  const LegacyScalar& s,
  const LegacyScalar& sk_spend,
  const LegacyScalar& m
);

// 11. New output: pq_amount_commitment = commit(a, pq_amount_randomness)
bool equation_11_new_output(
  const PQAmountCommitment& pq_amount_commitment,
  std::uint64_t a,
  const PQAmountRandomness& pq_amount_randomness
);

// migration of one legacy output into one post-quantum output

namespace MigrationProof
{
  struct Statement
  {
    LegacyKeyImage legacy_key_image;
    PQOwnedOutput pq_output;
    MigrationPath path;
  };

  // the private inputs of the equations; the comment on each field is its name in the equations
  struct Witness
  {
    std::uint64_t output_index;                  // j
    LegacyScalar output_secret_key;              // x
    std::uint64_t amount;                        // a
    PQAmountRandomness pq_amount_randomness;     // pq_amount_randomness

    LegacyScalar amount_mask;                    // z
    bool amount_mask_valid;

    LegacyScalar view_secret_key;                // sk_view
    bool tx_key_used;                            // tx_key_used
    bool tx_aux_key_used;                        // tx_aux_key_used
    bool view_secret_key_valid;

    KeyDerivationScheme key_derivation_scheme;   // scheme
    LegacySeedDerived seed_derived;                    // seed_derived_bytes
    LegacyScalar spend_secret_key;               // sk_spend
    std::uint32_t subaddress_major;              // major
    std::uint32_t subaddress_minor;              // minor
    LegacyScalar address_secret_key;             // s
    bool key_derivation_valid;
  };

  // Either transparent (zk_proof empty: the proof is the witness itself, so it hides nothing), or a STARK proof of
  // the relation made by pq-prove (zk_proof set, witness unused), checked through zk_verify_hook.
  struct Proof
  {
    Witness witness;
    std::vector<std::uint8_t> zk_proof;
  };

  // set by the daemon: checks a STARK proof against the statement and the legacy roots the node knows
  extern bool (*zk_verify_hook)(const Statement& statement, const std::vector<std::uint8_t>& zk_proof);

  bool relation(
    const LegacyState& legacy_state,
    const Statement& statement,
    const Witness& witness
  );

  // false when the witness does not satisfy the relation; proof is then left as it was
  bool prove(
    const LegacyState& legacy_state,
    const Statement& statement,
    const Witness& witness,
    Proof& proof
  );

  bool verify(
    const LegacyState& legacy_state,
    const Statement& statement,
    const Proof& proof
  );
}

inline bool MigrationProof::relation(
  const LegacyState& legacy_state,
  const Statement& statement,
  const Witness& witness
)
{
  // the variables of the equations, from the statement and the witness
  const LegacyKeyImage& I = statement.legacy_key_image;
  const PQAmountCommitment& pq_amount_commitment = statement.pq_output.amount_commitment;
  const MigrationPath path = statement.path;

  const std::uint64_t j = witness.output_index;
  const LegacyScalar& x = witness.output_secret_key;
  const std::uint64_t a = witness.amount;
  const PQAmountRandomness& pq_amount_randomness = witness.pq_amount_randomness;
  const LegacyScalar& z = witness.amount_mask;
  const LegacyScalar& sk_view = witness.view_secret_key;
  const bool tx_key_used = witness.tx_key_used;
  const bool tx_aux_key_used = witness.tx_aux_key_used;
  const KeyDerivationScheme scheme = witness.key_derivation_scheme;
  const LegacySeedDerived& seed_derived_bytes = witness.seed_derived;
  const LegacyScalar& sk_spend = witness.spend_secret_key;
  const std::uint32_t major = witness.subaddress_major;
  const std::uint32_t minor = witness.subaddress_minor;
  const LegacyScalar& s = witness.address_secret_key;

  // the temporaries of the equations
  LegacyOwnedOutput L = {};
  LegacyTxKey R = {};
  LegacyKeyDerivation D = {};
  LegacyScalar k = {};
  LegacyScalar m = {};

  // consensus verification of spent output

  // 1
  if (!equation_1_membership(legacy_state, j, L))
  {
    return false;
  }

  // 2
  if (!equation_2_ownership(L.owner_commitment, x))
  {
    return false;
  }

  // 3
  if (!equation_3_key_image(I, x, L.owner_commitment))
  {
    return false;
  }

  // 4
  if (L.open_amount_valid)
  {
    if (!equation_4a_amount_open(a, L.open_amount))
    {
      return false;
    }
  }
  else if (L.amount_commitment_valid && witness.amount_mask_valid)
  {
    if (!equation_4b_amount_hidden(L.amount_commitment, z, a))
    {
      return false;
    }
  }
  else
  {
    return false;
  }

  // wallet2 scanning of new output

  if (path == MigrationPath::spend_key_and_view_key || path == MigrationPath::seed)
  {
    if (!witness.view_secret_key_valid)
    {
      return false;
    }

    // 5
    if (tx_key_used && !tx_aux_key_used && L.tx_key_valid)
    {
      equation_5a_1_tx_key(L.tx_key, R);
      if (!equation_5a_2_key_derivation(sk_view, R, D))
      {
        return false;
      }
      equation_5a_3_shared_scalar(D, L.index, k);
    }
    else if (tx_aux_key_used && !tx_key_used && L.tx_aux_key_valid)
    {
      equation_5b_1_tx_aux_key(L.tx_aux_key, R);
      if (!equation_5b_2_key_derivation(sk_view, R, D))
      {
        return false;
      }
      equation_5b_3_shared_scalar(D, L.index, k);
    }
    else
    {
      return false;
    }

    // 7
    if (L.encrypted_amount_valid)
    {
      if (!equation_7a_1_amount(a, L.encrypted_amount, k))
      {
        return false;
      }
      if (!equation_7a_2_mask(z, k))
      {
        return false;
      }
    }
    else if (L.encrypted_mask_and_amount_long_valid)
    {
      if (!equation_7b_1_mask(z, L.encrypted_mask_long, k))
      {
        return false;
      }
      if (!equation_7b_2_amount(a, L.encrypted_amount_long, k))
      {
        return false;
      }
    }
  }

  // wallet2 compatible key derivation

  if (path == MigrationPath::seed)
  {
    if (!witness.key_derivation_valid)
    {
      return false;
    }

    // 6
    if (!equation_6_output_secret_key(x, k, s))
    {
      return false;
    }

    // 8
    if (scheme == KeyDerivationScheme::wallet2_electrum)
    {
      return false;
    }
    else if (scheme == KeyDerivationScheme::ledger)
    {
      if (!equation_8b_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8b_2_view_key(sk_view, sk_spend))
      {
        return false;
      }
    }
    else if (scheme == KeyDerivationScheme::mymonero)
    {
      if (!equation_8c_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8c_2_view_key(sk_view, seed_derived_bytes))
      {
        return false;
      }
    }
    else if (scheme == KeyDerivationScheme::trezor)
    {
      if (!equation_8d_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8d_2_view_key(sk_view, sk_spend))
      {
        return false;
      }
    }
    else if (scheme == KeyDerivationScheme::polyseed)
    {
      if (!equation_8e_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8e_2_view_key(sk_view, sk_spend))
      {
        return false;
      }
    }
    else if (scheme == KeyDerivationScheme::wallet2_electrum_hashed)
    {
      if (!equation_8f_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8f_2_view_key(sk_view, sk_spend))
      {
        return false;
      }
    }
    else if (scheme == KeyDerivationScheme::cake)
    {
      if (!equation_8g_1_spend_key(sk_spend, seed_derived_bytes))
      {
        return false;
      }
      if (!equation_8g_2_view_key(sk_view, sk_spend))
      {
        return false;
      }
    }
    else
    {
      return false;
    }

    // 9
    if (major == 0 && minor == 0)
    {
      equation_9a_subaddress_scalar_main(m);
    }
    else
    {
      equation_9b_subaddress_scalar(sk_view, major, minor, m);
    }

    // 10
    if (!equation_10_address_secret(s, sk_spend, m))
    {
      return false;
    }
  }

  // new with the migration

  // 11
  if (!equation_11_new_output(pq_amount_commitment, a, pq_amount_randomness))
  {
    return false;
  }

  return true;
}

inline bool MigrationProof::prove(
  const LegacyState& legacy_state,
  const Statement& statement,
  const Witness& witness,
  Proof& proof
)
{
  if (!relation(legacy_state, statement, witness))
  {
    return false;
  }
  proof.witness = witness;
  return true;
}

inline bool MigrationProof::verify(
  const LegacyState& legacy_state,
  const Statement& statement,
  const Proof& proof
)
{
  if (!proof.zk_proof.empty())
  {
    return zk_verify_hook && zk_verify_hook(statement, proof.zk_proof);
  }
  return relation(legacy_state, statement, proof.witness);
}

namespace MigrationConfig
{
  // how long a migration without a seed waits for its legacy mint, in seconds; 2 years unless the daemon is
  // started with --pq-migration-delay
  extern std::uint64_t delay;
}

enum class MigrationTransactionType : std::uint8_t
{
  legacy_output,
  time_update
};

// migrates one legacy output into one post-quantum output
struct MigrationLegacyOutputTransaction
{
  LegacyKeyImage legacy_key_image;
  PQOwnedOutput pq_output;
  MigrationPath path;
  MigrationProof::Proof proof;

  // the turnstile: the amount, in the clear, with the randomness that opens pq_output's amount commitment to it
  std::uint64_t amount;
  PQAmountRandomness amount_randomness;
};

// sets the time, in seconds, that the delay of the migrations without a seed is measured in
struct MigrationTimeUpdateTransaction
{
  std::uint64_t time;
};

// one transaction of the migration: its type, and the field of that type
struct MigrationTransaction
{
  MigrationTransactionType type;
  MigrationLegacyOutputTransaction legacy_output;
  MigrationTimeUpdateTransaction time_update;
};

// the state of the migration itself
struct MigrationState
{
  // the time in seconds, as the last time update set it
  std::uint64_t time;

  // the legacy key images that got a legacy mint, and the amount of each
  std::vector<LegacyKeyImage> migrated_key_images;
  std::vector<std::uint64_t> migrated_amounts;

  // merge id -> the transactions applied in that merge; a migration without a seed is waiting as long as its key
  // image is not migrated
  std::vector<std::vector<MigrationTransaction>> applied_migration_transactions;

  // merge id -> the merge count of pq_state at that merge
  std::vector<std::uint64_t> pq_merge_ids;

  // merge id -> how many key images that merge added to migrated_key_images
  std::vector<std::uint64_t> migrated_counts;
};

enum class MigrationStatusType : std::uint8_t
{
  spent,
  not_migrated,
  waiting,
  migrated
};

// what has happened to one legacy output, by its key image
struct MigrationStatus
{
  MigrationStatusType type;

  // for waiting: the seconds left until it gets its new output; 0 otherwise
  std::uint64_t waiting_time_left;

  // for waiting: the new output it will get; for migrated: the new output it got
  PQOwnedOutput pq_output;

  // for waiting and migrated: the amount shown
  std::uint64_t amount;
};

inline bool is_migrated(const MigrationState& migration_state, const LegacyKeyImage& legacy_key_image)
{
  for (const LegacyKeyImage& migrated : migration_state.migrated_key_images)
  {
    if (legacy_key_image_equal(migrated, legacy_key_image))
    {
      return true;
    }
  }
  return false;
}

// the turnstile's count: the coins that got their legacy mint
inline Coins migrated_total(const MigrationState& migration_state)
{
  Coins total = 0;
  for (const std::uint64_t amount : migration_state.migrated_amounts)
  {
    total += amount;
  }
  return total;
}

// the coins of the migrations without a seed that still wait for their legacy mint
inline Coins waiting_total(const MigrationState& migration_state)
{
  Coins total = 0;
  for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
  {
    for (const MigrationTransaction& applied : merge)
    {
      if (applied.type == MigrationTransactionType::legacy_output && applied.legacy_output.path != MigrationPath::seed
          && !is_migrated(migration_state, applied.legacy_output.legacy_key_image))
      {
        total += applied.legacy_output.amount;
      }
    }
  }
  return total;
}

// the amount shown is the one inside the new output's commitment; the proof ties that one to the legacy output
inline bool shown_amount_matches(const MigrationLegacyOutputTransaction& legacy_output)
{
  return equation_11_new_output(legacy_output.pq_output.amount_commitment, legacy_output.amount,
                                legacy_output.amount_randomness);
}

// 1, 2 or 5 times a power of ten, from 0.01 to 10,000 XMR: what pq-wallet split pays (pieces.rs)
inline bool is_round_amount(std::uint64_t amount)
{
  constexpr std::uint64_t smallest = 10000000000ull, largest = 10000000000000000ull;
  if (amount < smallest || amount > largest)
  {
    return false;
  }
  while (amount % 10 == 0)
  {
    amount /= 10;
  }
  return amount == 1 || amount == 2 || amount == 5;
}

// no more coins come through than were ever made. A migration without a seed also leaves room for the ones that wait.
// One with a seed does not: a false claim that waits must not keep an owner out
inline bool fits_supply(
  const LegacyState& legacy_state,
  const MigrationState& migration_state,
  MigrationPath path,
  std::uint64_t amount
)
{
  Coins total = migrated_total(migration_state) + amount;
  if (path != MigrationPath::seed)
  {
    total += waiting_total(migration_state);
  }
  return total <= legacy_state.supply;
}

inline MigrationStatus migration_status(
  const LegacyState& legacy_state,
  const MigrationState& migration_state,
  const LegacyKeyImage& legacy_key_image
)
{
  MigrationStatus status = {};
  for (const LegacyKeyImage& used : legacy_state.used_key_images)
  {
    if (legacy_key_image_equal(used, legacy_key_image))
    {
      status.type = MigrationStatusType::spent;
      return status;
    }
  }

  const bool migrated = is_migrated(migration_state, legacy_key_image);

  status.type = MigrationStatusType::not_migrated;
  std::uint64_t applied_time = 0;
  for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
  {
    for (const MigrationTransaction& applied : merge)
    {
      if (applied.type == MigrationTransactionType::time_update)
      {
        applied_time = applied.time_update.time;
      }
      else if (applied.type == MigrationTransactionType::legacy_output
               && legacy_key_image_equal(applied.legacy_output.legacy_key_image, legacy_key_image))
      {
        if (migrated)
        {
          // the new output went to the migration with a seed if there is one, otherwise to the one without
          status.type = MigrationStatusType::migrated;
          status.pq_output = applied.legacy_output.pq_output;
          status.amount = applied.legacy_output.amount;
          if (applied.legacy_output.path == MigrationPath::seed)
          {
            return status;
          }
        }
        else
        {
          status.type = MigrationStatusType::waiting;
          status.pq_output = applied.legacy_output.pq_output;
          status.amount = applied.legacy_output.amount;
          if (migration_state.time - applied_time < MigrationConfig::delay)
          {
            status.waiting_time_left = MigrationConfig::delay - (migration_state.time - applied_time);
          }
          return status;
        }
      }
    }
  }
  return status;
}

namespace PQTransferProof
{
  // checks the proof of a transfer against pq_state as it is before the transfer; set by the node
  extern bool (*verify_hook)(const PQState& pq_state, const PQTransferTransaction& transfer);
}

inline bool pq_key_image_equal(const PQKeyImage& a, const PQKeyImage& b)
{
  return a.bytes == b.bytes;
}

// applies one merge of transfers to pq_state; refuses the whole merge if any transfer is refused: a key image that
// is used already, or twice; no input or no output; a proof that does not verify
inline bool apply_pq_transactions(
  PQState& pq_state,
  const std::vector<PQTransaction>& transactions
)
{
  PQState next = pq_state;
  for (const PQTransaction& transaction : transactions)
  {
    if (transaction.type != PQTransactionType::transfer)
    {
      // legacy mints come only from the migration
      return false;
    }
    const PQTransferTransaction& transfer = transaction.transfer;
    if (transfer.key_images.empty() || transfer.outputs.empty())
    {
      return false;
    }
    for (std::uint64_t i = 0; i < transfer.key_images.size(); ++i)
    {
      for (const PQKeyImage& used : next.used_key_images)
      {
        if (pq_key_image_equal(used, transfer.key_images[i]))
        {
          return false;
        }
      }
      for (std::uint64_t k = 0; k < i; ++k)
      {
        if (pq_key_image_equal(transfer.key_images[k], transfer.key_images[i]))
        {
          return false;
        }
      }
    }
    if (!PQTransferProof::verify_hook || !PQTransferProof::verify_hook(next, transfer))
    {
      return false;
    }
    for (const PQKeyImage& key_image : transfer.key_images)
    {
      next.used_key_images.push_back(key_image);
    }
    for (const PQOwnedOutput& output : transfer.outputs)
    {
      next.outputs.push_back(output);
    }
  }
  next.applied_transactions.push_back(transactions);
  pq_state = next;
  return true;
}

// undoes the newest merge of pq_state
inline void pop_pq_merge(PQState& pq_state)
{
  const std::vector<PQTransaction>& pq_merge = pq_state.applied_transactions.back();
  for (std::uint64_t i = 0; i < pq_merge.size(); ++i)
  {
    const PQTransaction& pq_applied = pq_merge[pq_merge.size() - 1 - i];
    if (pq_applied.type == PQTransactionType::legacy_mint)
    {
      pq_state.outputs.pop_back();
      pq_state.legacy_mint_count -= 1;
    }
    else if (pq_applied.type == PQTransactionType::transfer)
    {
      for (std::uint64_t k = 0; k < pq_applied.transfer.outputs.size(); ++k)
      {
        pq_state.outputs.pop_back();
      }
      for (std::uint64_t k = 0; k < pq_applied.transfer.key_images.size(); ++k)
      {
        pq_state.used_key_images.pop_back();
      }
    }
  }
  pq_state.applied_transactions.pop_back();
}

// rolls pq_state back to pq_merge_id: that merge and every later one are undone; then sync_migration_state
inline bool rollback_pq_transactions(
  PQState& pq_state,
  std::uint64_t pq_merge_id
)
{
  if (pq_merge_id > pq_state.applied_transactions.size())
  {
    return false;
  }
  while (pq_state.applied_transactions.size() > pq_merge_id)
  {
    pop_pq_merge(pq_state);
  }
  return true;
}

// after pq_state rolled back on its own: drops the newest merges of migration_state whose legacy mints pq_state no
// longer holds; false, with nothing changed, if no number of whole merges brings the two in line
inline bool sync_migration_state(
  MigrationState& migration_state,
  const PQState& pq_state
)
{
  std::uint64_t merges_left = migration_state.applied_migration_transactions.size();
  std::uint64_t migrated_left = migration_state.migrated_key_images.size();
  while (migrated_left > pq_state.legacy_mint_count)
  {
    migrated_left -= migration_state.migrated_counts[merges_left - 1];
    merges_left -= 1;
  }
  if (migrated_left != pq_state.legacy_mint_count)
  {
    return false;
  }

  while (migration_state.applied_migration_transactions.size() > merges_left)
  {
    for (std::uint64_t i = 0; i < migration_state.migrated_counts.back(); ++i)
    {
      migration_state.migrated_key_images.pop_back();
      migration_state.migrated_amounts.pop_back();
    }
    migration_state.applied_migration_transactions.pop_back();
    migration_state.pq_merge_ids.pop_back();
    migration_state.migrated_counts.pop_back();
  }
  migration_state.time = 0;
  for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
  {
    for (const MigrationTransaction& applied : merge)
    {
      if (applied.type == MigrationTransactionType::time_update)
      {
        migration_state.time = applied.time_update.time;
      }
    }
  }
  return true;
}

inline bool apply_migration_transactions(
  const LegacyState& legacy_state,
  MigrationState& migration_state,
  PQState& pq_state,
  const std::vector<MigrationTransaction>& transactions
)
{
  if (migration_state.migrated_key_images.size() != pq_state.legacy_mint_count)
  {
    return false;
  }

  // this merge, filled as its transactions are applied
  const std::uint64_t time_before = migration_state.time;
  migration_state.applied_migration_transactions.push_back({});
  migration_state.pq_merge_ids.push_back(pq_state.applied_transactions.size());
  migration_state.migrated_counts.push_back(0);
  std::vector<PQTransaction> pq_step = {};
  bool refused = false;

  for (const MigrationTransaction& transaction : transactions)
  {
    if (transaction.type == MigrationTransactionType::time_update)
    {
      const MigrationTimeUpdateTransaction& time_update = transaction.time_update;
      if (time_update.time < migration_state.time)
      {
        refused = true;
        break;
      }

      migration_state.applied_migration_transactions.back().push_back(transaction);
      migration_state.time = time_update.time;

      // the waiting transactions whose delay is over get their legacy mint
      std::uint64_t applied_time = 0;
      for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
      {
        for (const MigrationTransaction& applied : merge)
        {
          if (applied.type == MigrationTransactionType::time_update)
          {
            applied_time = applied.time_update.time;
          }
          else if (applied.type == MigrationTransactionType::legacy_output)
          {
            const MigrationLegacyOutputTransaction& waiting_output = applied.legacy_output;
            bool ready = true;
            if (waiting_output.path == MigrationPath::seed)
            {
              ready = false;
            }
            if (migration_state.time - applied_time < MigrationConfig::delay)
            {
              ready = false;
            }
            if (is_migrated(migration_state, waiting_output.legacy_key_image))
            {
              ready = false;
            }
            // migrations with a seed may have used up the supply since: then this one keeps waiting
            if (ready && migrated_total(migration_state) + waiting_output.amount > legacy_state.supply)
            {
              ready = false;
            }
            if (ready)
            {
              migration_state.migrated_key_images.push_back(waiting_output.legacy_key_image);
              migration_state.migrated_amounts.push_back(waiting_output.amount);
              migration_state.migrated_counts.back() += 1;

              PQTransaction pq_transaction = {};
              pq_transaction.type = PQTransactionType::legacy_mint;
              pq_transaction.legacy_mint.output = waiting_output.pq_output;
              pq_step.push_back(pq_transaction);
              pq_state.outputs.push_back(waiting_output.pq_output);
            }
          }
        }
      }
    }
    else if (transaction.type == MigrationTransactionType::legacy_output)
    {
      const MigrationLegacyOutputTransaction& legacy_output = transaction.legacy_output;
      for (const LegacyKeyImage& used : legacy_state.used_key_images)
      {
        if (legacy_key_image_equal(used, legacy_output.legacy_key_image))
        {
          refused = true;
        }
      }
      if (is_migrated(migration_state, legacy_output.legacy_key_image))
      {
        refused = true;
      }
      if (!shown_amount_matches(legacy_output)
          || !fits_supply(legacy_state, migration_state, legacy_output.path, legacy_output.amount))
      {
        refused = true;
      }
      if (!refused)
      {
        MigrationProof::Statement statement = {};
        statement.legacy_key_image = legacy_output.legacy_key_image;
        statement.pq_output = legacy_output.pq_output;
        statement.path = legacy_output.path;
        if (!MigrationProof::verify(legacy_state, statement, legacy_output.proof))
        {
          refused = true;
        }
      }
      // without a seed: not while another one is waiting on the same key image
      if (legacy_output.path != MigrationPath::seed)
      {
        for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
        {
          for (const MigrationTransaction& applied : merge)
          {
            if (applied.type == MigrationTransactionType::legacy_output
                && legacy_key_image_equal(applied.legacy_output.legacy_key_image, legacy_output.legacy_key_image))
            {
              refused = true;
            }
          }
        }
      }
      if (refused)
      {
        break;
      }

      migration_state.applied_migration_transactions.back().push_back(transaction);

      if (legacy_output.path == MigrationPath::seed)
      {
        migration_state.migrated_key_images.push_back(legacy_output.legacy_key_image);
        migration_state.migrated_amounts.push_back(legacy_output.amount);
        migration_state.migrated_counts.back() += 1;

        PQTransaction pq_transaction = {};
        pq_transaction.type = PQTransactionType::legacy_mint;
        pq_transaction.legacy_mint.output = legacy_output.pq_output;
        pq_step.push_back(pq_transaction);
        pq_state.outputs.push_back(legacy_output.pq_output);
      }
    }
    else
    {
      refused = true;
      break;
    }
  }

  if (refused)
  {
    for (std::uint64_t i = 0; i < migration_state.migrated_counts.back(); ++i)
    {
      migration_state.migrated_key_images.pop_back();
      migration_state.migrated_amounts.pop_back();
      pq_state.outputs.pop_back();
    }
    migration_state.applied_migration_transactions.pop_back();
    migration_state.pq_merge_ids.pop_back();
    migration_state.migrated_counts.pop_back();
    migration_state.time = time_before;
    return false;
  }

  if (migration_state.applied_migration_transactions.back().empty())
  {
    migration_state.applied_migration_transactions.pop_back();
    migration_state.pq_merge_ids.pop_back();
    migration_state.migrated_counts.pop_back();
    return true;
  }

  if (!pq_step.empty())
  {
    pq_state.applied_transactions.push_back(pq_step);
    pq_state.legacy_mint_count += pq_step.size();
  }
  return true;
}

// rolls back to merge_id: that merge and every later one are undone
inline bool rollback_migration_transactions(
  MigrationState& migration_state,
  PQState& pq_state,
  std::uint64_t merge_id
)
{
  if (migration_state.migrated_key_images.size() != pq_state.legacy_mint_count)
  {
    return false;
  }

  if (merge_id > migration_state.applied_migration_transactions.size())
  {
    return false;
  }

  while (migration_state.applied_migration_transactions.size() > merge_id)
  {
    if (migration_state.migrated_counts.back() > 0)
    {
      const std::uint64_t pq_merge_id = migration_state.pq_merge_ids.back();
      while (pq_state.applied_transactions.size() > pq_merge_id)
      {
        pop_pq_merge(pq_state);
      }
    }

    for (std::uint64_t i = 0; i < migration_state.migrated_counts.back(); ++i)
    {
      migration_state.migrated_key_images.pop_back();
      migration_state.migrated_amounts.pop_back();
    }
    migration_state.applied_migration_transactions.pop_back();
    migration_state.pq_merge_ids.pop_back();
    migration_state.migrated_counts.pop_back();
  }

  migration_state.time = 0;
  for (const std::vector<MigrationTransaction>& merge : migration_state.applied_migration_transactions)
  {
    for (const MigrationTransaction& applied : merge)
    {
      if (applied.type == MigrationTransactionType::time_update)
      {
        migration_state.time = applied.time_update.time;
      }
    }
  }
  return true;
}

// migration of one legacy output: what the proof shows

/*```markdown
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
```*/

// what happens to one legacy output: what migration_status tells

/*```markdown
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
```*/

}
