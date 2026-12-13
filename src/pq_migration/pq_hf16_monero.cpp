#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sodium.h>
#ifdef PQ_HAVE_SECP256K1
#include <secp256k1.h>
#endif

extern "C"
{
#include "crypto-ops.h"
#include "keccak.h"
}

#include "pq_hf16.hpp"

namespace PQHF16
{

static bool legacy_owner_commitment_equal(
  const LegacyOwnersCommitment& a,
  const LegacyOwnersCommitment& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

bool legacy_key_image_equal(
  const LegacyKeyImage& a,
  const LegacyKeyImage& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

static bool legacy_amount_commitment_equal(
  const LegacyAmountCommitment& a,
  const LegacyAmountCommitment& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

static bool legacy_scalar_equal(
  const LegacyScalar& a,
  const LegacyScalar& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

// the point H of the amount commitments
static const unsigned char legacy_H_bytes[32] =
{
  0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
  0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94
};

// the number 32 bytes are, mod the group order
static LegacyScalar legacy_reduce(
  const std::array<std::uint8_t, 32>& bytes
)
{
  LegacyScalar result = {};
  std::memcpy(result.bytes.data(), bytes.data(), 32);
  sc_reduce32(result.bytes.data());
  return result;
}

// Hs: Keccak of the input, mod the group order
static LegacyScalar legacy_hash_to_scalar(
  const unsigned char* input,
  std::size_t input_size
)
{
  LegacyScalar result = {};
  keccak(input, input_size, result.bytes.data(), 32);
  sc_reduce32(result.bytes.data());
  return result;
}

static LegacyOwnersCommitment legacy_owner_commitment(
  const LegacyScalar& x
)
{
  const LegacyScalar x_reduced = legacy_reduce(x.bytes);
  ge_p3 point = {};
  ge_scalarmult_base(&point, x_reduced.bytes.data());
  LegacyOwnersCommitment result = {};
  ge_p3_tobytes(result.bytes.data(), &point);
  return result;
}

static LegacyKeyImage legacy_key_image(
  const LegacyScalar& x,
  const LegacyOwnersCommitment& owner_commitment
)
{
  unsigned char hash[32] = {};
  keccak(owner_commitment.bytes.data(), 32, hash, 32);
  ge_p2 hashed = {};
  ge_fromfe_frombytes_vartime(&hashed, hash);
  ge_p1p1 hashed_times_8 = {};
  ge_mul8(&hashed_times_8, &hashed);
  ge_p3 Hp = {};
  ge_p1p1_to_p3(&Hp, &hashed_times_8);

  const LegacyScalar x_reduced = legacy_reduce(x.bytes);
  ge_p2 image = {};
  ge_scalarmult(&image, x_reduced.bytes.data(), &Hp);
  LegacyKeyImage result = {};
  ge_tobytes(result.bytes.data(), &image);
  return result;
}

static LegacyAmountCommitment legacy_amount_commitment(
  const LegacyScalar& z,
  std::uint64_t a
)
{
  ge_p3 H = {};
  ge_frombytes_vartime(&H, legacy_H_bytes);
  unsigned char a_scalar[32] = {};
  std::memcpy(a_scalar, &a, 8);
  const LegacyScalar z_reduced = legacy_reduce(z.bytes);
  ge_p2 commitment = {};
  ge_double_scalarmult_base_vartime(&commitment, a_scalar, &H, z_reduced.bytes.data());
  LegacyAmountCommitment result = {};
  ge_tobytes(result.bytes.data(), &commitment);
  return result;
}

static LegacyScalar wallet2_output_secret_key(
  const LegacyScalar& k,
  const LegacyScalar& s
)
{
  const LegacyScalar k_reduced = legacy_reduce(k.bytes);
  const LegacyScalar s_reduced = legacy_reduce(s.bytes);
  LegacyScalar result = {};
  sc_add(result.bytes.data(), k_reduced.bytes.data(), s_reduced.bytes.data());
  return result;
}

static LegacyScalar wallet2_subaddress_scalar(
  const LegacyScalar& sk_view,
  std::uint32_t major,
  std::uint32_t minor
)
{
  unsigned char input[8 + 32 + 4 + 4] = {};
  std::memcpy(input, "SubAddr\0", 8);
  std::memcpy(input + 8, sk_view.bytes.data(), 32);
  std::memcpy(input + 40, &major, 4);
  std::memcpy(input + 44, &minor, 4);
  return legacy_hash_to_scalar(input, sizeof(input));
}

static LegacyScalar wallet2_address_secret(
  const LegacyScalar& sk_spend,
  const LegacyScalar& m
)
{
  const LegacyScalar sk_spend_reduced = legacy_reduce(sk_spend.bytes);
  const LegacyScalar m_reduced = legacy_reduce(m.bytes);
  LegacyScalar result = {};
  sc_add(result.bytes.data(), sk_spend_reduced.bytes.data(), m_reduced.bytes.data());
  return result;
}

static std::array<std::uint8_t, 32> pbkdf2_hmac_sha256(
  const std::uint8_t* password,
  std::size_t password_size,
  const std::uint8_t* salt,
  std::size_t salt_size,
  std::uint64_t rounds
)
{
  const std::uint8_t block_index[4] = {0, 0, 0, 1};
  std::array<std::uint8_t, 32> u = {};
  crypto_auth_hmacsha256_state state;
  crypto_auth_hmacsha256_init(&state, password, password_size);
  crypto_auth_hmacsha256_update(&state, salt, salt_size);
  crypto_auth_hmacsha256_update(&state, block_index, 4);
  crypto_auth_hmacsha256_final(&state, u.data());
  std::array<std::uint8_t, 32> result = u;
  for (std::uint64_t round = 1; round < rounds; ++round)
  {
    crypto_auth_hmacsha256_init(&state, password, password_size);
    crypto_auth_hmacsha256_update(&state, u.data(), 32);
    crypto_auth_hmacsha256_final(&state, u.data());
    for (std::size_t i = 0; i < 32; ++i)
    {
      result[i] ^= u[i];
    }
  }
  return result;
}

// the equations

bool equation_1_membership(
  const LegacyState& legacy_state,
  std::uint64_t j,
  LegacyOwnedOutput& L
)
{
  if (j >= legacy_state.outputs.size())
  {
    return false;
  }
  L = legacy_state.outputs[j];
  return true;
}

bool equation_2_ownership(
  const LegacyOwnersCommitment& owner_commitment,
  const LegacyScalar& x
)
{
  return legacy_owner_commitment_equal(owner_commitment, legacy_owner_commitment(x));
}

bool equation_3_key_image(
  const LegacyKeyImage& I,
  const LegacyScalar& x,
  const LegacyOwnersCommitment& owner_commitment
)
{
  return legacy_key_image_equal(I, legacy_key_image(x, owner_commitment));
}

bool equation_4a_amount_open(
  std::uint64_t a,
  std::uint64_t open_amount
)
{
  return a == open_amount;
}

bool equation_4b_amount_hidden(
  const LegacyAmountCommitment& amount_commitment,
  const LegacyScalar& z,
  std::uint64_t a
)
{
  return legacy_amount_commitment_equal(amount_commitment, legacy_amount_commitment(z, a));
}

void equation_5a_1_tx_key(
  const LegacyTxKey& tx_key,
  LegacyTxKey& R
)
{
  R = tx_key;
}

bool equation_5a_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
)
{
  ge_p3 R_point = {};
  if (ge_frombytes_vartime(&R_point, R.bytes.data()) != 0)
  {
    return false;
  }
  const LegacyScalar sk_view_reduced = legacy_reduce(sk_view.bytes);
  ge_p2 shared = {};
  ge_scalarmult(&shared, sk_view_reduced.bytes.data(), &R_point);
  ge_p1p1 shared_times_8 = {};
  ge_mul8(&shared_times_8, &shared);
  ge_p1p1_to_p2(&shared, &shared_times_8);
  ge_tobytes(D.bytes.data(), &shared);
  return true;
}

void equation_5a_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
)
{
  unsigned char input[32 + 10] = {};
  std::memcpy(input, D.bytes.data(), 32);
  std::size_t input_size = 32;
  while (index >= 0x80)
  {
    input[input_size] = static_cast<unsigned char>(index & 0x7f) | 0x80;
    input_size += 1;
    index >>= 7;
  }
  input[input_size] = static_cast<unsigned char>(index);
  input_size += 1;
  k = legacy_hash_to_scalar(input, input_size);
}

void equation_5b_1_tx_aux_key(
  const LegacyTxKey& tx_aux_key,
  LegacyTxKey& R
)
{
  R = tx_aux_key;
}

bool equation_5b_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
)
{
  ge_p3 R_point = {};
  if (ge_frombytes_vartime(&R_point, R.bytes.data()) != 0)
  {
    return false;
  }
  const LegacyScalar sk_view_reduced = legacy_reduce(sk_view.bytes);
  ge_p2 shared = {};
  ge_scalarmult(&shared, sk_view_reduced.bytes.data(), &R_point);
  ge_p1p1 shared_times_8 = {};
  ge_mul8(&shared_times_8, &shared);
  ge_p1p1_to_p2(&shared, &shared_times_8);
  ge_tobytes(D.bytes.data(), &shared);
  return true;
}

void equation_5b_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
)
{
  unsigned char input[32 + 10] = {};
  std::memcpy(input, D.bytes.data(), 32);
  std::size_t input_size = 32;
  while (index >= 0x80)
  {
    input[input_size] = static_cast<unsigned char>(index & 0x7f) | 0x80;
    input_size += 1;
    index >>= 7;
  }
  input[input_size] = static_cast<unsigned char>(index);
  input_size += 1;
  k = legacy_hash_to_scalar(input, input_size);
}

bool equation_6_output_secret_key(
  const LegacyScalar& x,
  const LegacyScalar& k,
  const LegacyScalar& s
)
{
  return legacy_scalar_equal(x, wallet2_output_secret_key(k, s));
}

bool equation_7a_1_amount(
  std::uint64_t a,
  const LegacyEncryptedAmount& encrypted_amount,
  const LegacyScalar& k
)
{
  unsigned char input[6 + 32] = {};
  std::memcpy(input, "amount", 6);
  std::memcpy(input + 6, k.bytes.data(), 32);
  unsigned char pad[32] = {};
  keccak(input, sizeof(input), pad, 32);
  std::uint64_t pad_number = 0;
  std::uint64_t encrypted_number = 0;
  std::memcpy(&pad_number, pad, 8);
  std::memcpy(&encrypted_number, encrypted_amount.bytes.data(), 8);
  return a == (encrypted_number ^ pad_number);
}

bool equation_7a_2_mask(
  const LegacyScalar& z,
  const LegacyScalar& k
)
{
  unsigned char input[15 + 32] = {};
  std::memcpy(input, "commitment_mask", 15);
  std::memcpy(input + 15, k.bytes.data(), 32);
  const LegacyScalar mask = legacy_hash_to_scalar(input, sizeof(input));
  return legacy_scalar_equal(z, mask);
}

bool equation_7b_1_mask(
  const LegacyScalar& z,
  const LegacyEncryptedMaskLong& encrypted_mask_long,
  const LegacyScalar& k
)
{
  const LegacyScalar first = legacy_hash_to_scalar(k.bytes.data(), 32);
  const LegacyScalar encrypted = legacy_reduce(encrypted_mask_long.bytes);
  LegacyScalar mask = {};
  sc_sub(mask.bytes.data(), encrypted.bytes.data(), first.bytes.data());
  return legacy_scalar_equal(z, mask);
}

bool equation_7b_2_amount(
  std::uint64_t a,
  const LegacyEncryptedAmountLong& encrypted_amount_long,
  const LegacyScalar& k
)
{
  const LegacyScalar first = legacy_hash_to_scalar(k.bytes.data(), 32);
  const LegacyScalar second = legacy_hash_to_scalar(first.bytes.data(), 32);
  const LegacyScalar encrypted = legacy_reduce(encrypted_amount_long.bytes);
  LegacyScalar amount = {};
  sc_sub(amount.bytes.data(), encrypted.bytes.data(), second.bytes.data());
  LegacyScalar a_scalar = {};
  std::memcpy(a_scalar.bytes.data(), &a, 8);
  return legacy_scalar_equal(a_scalar, amount);
}

bool equation_8a_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  std::array<std::uint8_t, 32> bytes = {};
  std::memcpy(bytes.data(), seed_derived_bytes.bytes.data(), 32);
  const LegacyScalar derived = legacy_reduce(bytes);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8a_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8b_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  const LegacyScalar derived = legacy_hash_to_scalar(seed_derived_bytes.bytes.data(), 32);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8b_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8c_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 16)
  {
    return false;
  }
  const LegacyScalar derived = legacy_hash_to_scalar(seed_derived_bytes.bytes.data(), 16);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8c_2_view_key(
  const LegacyScalar& sk_view,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 16)
  {
    return false;
  }
  std::array<std::uint8_t, 32> first = {};
  keccak(seed_derived_bytes.bytes.data(), 16, first.data(), 32);
  const LegacyScalar derived = legacy_hash_to_scalar(first.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8d_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 192)
  {
    return false;
  }
  std::array<std::uint8_t, 64> hash = {};
  crypto_hash_sha512(hash.data(), seed_derived_bytes.bytes.data(), 192);
  std::array<std::uint8_t, 32> first = {};
  std::memcpy(first.data(), hash.data(), 32);
  const LegacyScalar derived = legacy_reduce(first);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8d_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8e_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 64)
  {
    return false;
  }
  const std::array<std::uint8_t, 32> key = pbkdf2_hmac_sha256(seed_derived_bytes.bytes.data(), 32, seed_derived_bytes.bytes.data() + 32, 32, 10000);
  const LegacyScalar derived = legacy_reduce(key);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8e_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8f_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  const LegacyScalar derived = legacy_hash_to_scalar(seed_derived_bytes.bytes.data(), 32);
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8f_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8g_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
#ifndef PQ_HAVE_SECP256K1
  (void)sk_spend;
  (void)seed_derived_bytes;
  return false;
#else
  if (seed_derived_bytes.bytes.size() != 64)
  {
    return false;
  }
  const std::uint8_t* k_par = seed_derived_bytes.bytes.data();
  const std::uint8_t* c_par = seed_derived_bytes.bytes.data() + 32;
  secp256k1_context* context = secp256k1_context_create(SECP256K1_CONTEXT_SIGN); // older libsecp256k1 (Ubuntu 22.04) aborts on pubkey_create without SIGN
  secp256k1_pubkey parent_public = {};
  if (!secp256k1_ec_pubkey_create(context, &parent_public, k_par))
  {
    secp256k1_context_destroy(context);
    return false;
  }
  std::array<std::uint8_t, 37> message = {};
  std::size_t compressed_size = 33;
  secp256k1_ec_pubkey_serialize(context, message.data(), &compressed_size, &parent_public, SECP256K1_EC_COMPRESSED);
  std::array<std::uint8_t, 64> mac = {};
  crypto_auth_hmacsha512(mac.data(), message.data(), 37, c_par);
  std::array<std::uint8_t, 32> k = {};
  std::memcpy(k.data(), k_par, 32);
  if (!secp256k1_ec_seckey_tweak_add(context, k.data(), mac.data()))
  {
    secp256k1_context_destroy(context);
    return false;
  }
  secp256k1_context_destroy(context);
  const LegacyScalar derived = legacy_reduce(k);
  return legacy_scalar_equal(sk_spend, derived);
#endif
}

bool equation_8g_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  const LegacyScalar derived = legacy_hash_to_scalar(sk_spend.bytes.data(), 32);
  return legacy_scalar_equal(sk_view, derived);
}

void equation_9a_subaddress_scalar_main(
  LegacyScalar& m
)
{
  m = {};
}

void equation_9b_subaddress_scalar(
  const LegacyScalar& sk_view,
  std::uint32_t major,
  std::uint32_t minor,
  LegacyScalar& m
)
{
  m = wallet2_subaddress_scalar(sk_view, major, minor);
}

bool equation_10_address_secret(
  const LegacyScalar& s,
  const LegacyScalar& sk_spend,
  const LegacyScalar& m
)
{
  return legacy_scalar_equal(s, wallet2_address_secret(sk_spend, m));
}

std::uint64_t MigrationConfig::delay = 2 * 365 * 24 * 60 * 60;

bool (*MigrationProof::zk_verify_hook)(const Statement&, const std::vector<std::uint8_t>&) = nullptr;
bool (*PQTransferProof::verify_hook)(const PQState&, const PQTransferTransaction&) = nullptr;

// 11. New output. The post-quantum primitives are not chosen yet, so this proof of concept uses a hash commitment:
// pq_amount_commitment = Keccak256("pq_amount_commitment" || a, 8 bytes little endian || pq_amount_randomness),
// with 32 bytes of randomness. Binding and hiding rest on Keccak only.
bool equation_11_new_output(
  const PQAmountCommitment& pq_amount_commitment,
  std::uint64_t a,
  const PQAmountRandomness& pq_amount_randomness
)
{
  if (pq_amount_randomness.bytes.size() != 32 || pq_amount_commitment.bytes.size() != 32)
  {
    return false;
  }
  unsigned char input[20 + 8 + 32] = {};
  std::memcpy(input, "pq_amount_commitment", 20);
  for (int i = 0; i < 8; ++i)
  {
    input[20 + i] = static_cast<unsigned char>(a >> (8 * i));
  }
  std::memcpy(input + 28, pq_amount_randomness.bytes.data(), 32);
  unsigned char hash[32] = {};
  keccak(input, sizeof(input), hash, 32);
  return std::memcmp(hash, pq_amount_commitment.bytes.data(), 32) == 0;
}

}
