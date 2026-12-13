#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>

#include <sodium.h>

#include "wipeable_string.h"
#include "mnemonics/electrum-words.h"

extern "C"
{
#include "crypto-ops.h"
#include "keccak.h"
}

#include "pq_hf16.hpp"
#include "crypto/crypto.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"

static bool wallet2_electrum_new_seed(
  std::string& seed
)
{
  unsigned char bytes[32] = {};
  randombytes_buf(bytes, 32);
  sc_reduce32(bytes);
  epee::wipeable_string words;
  if (!crypto::ElectrumWords::bytes_to_words(reinterpret_cast<const char*>(bytes), 32, words, "English"))
  {
    return false;
  }
  seed.assign(words.data(), words.size());
  return true;
}

static bool wallet2_electrum_seed_derived_bytes(
  const std::string& seed,
  PQHF16::LegacySeedDerived& seed_derived
)
{
  epee::wipeable_string bytes;
  std::string language;
  if (!crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(seed), bytes, 32, false, language))
  {
    return false;
  }
  if (bytes.size() != 32)
  {
    return false;
  }
  seed_derived.bytes.assign(bytes.data(), bytes.data() + 32);
  return true;
}

static PQHF16::LegacyScalar wallet2_electrum_spend_secret(
  const PQHF16::LegacySeedDerived& seed_derived
)
{
  PQHF16::LegacyScalar sk_spend = {};
  std::memcpy(sk_spend.bytes.data(), seed_derived.bytes.data(), 32);
  sc_reduce32(sk_spend.bytes.data());
  return sk_spend;
}

static bool wallet2_electrum_hashed_new_seed(
  std::string& seed
)
{
  unsigned char bytes[32] = {};
  randombytes_buf(bytes, 32);
  epee::wipeable_string words;
  if (!crypto::ElectrumWords::bytes_to_words(reinterpret_cast<const char*>(bytes), 32, words, "English"))
  {
    return false;
  }
  seed.assign(words.data(), words.size());
  return true;
}

static bool wallet2_electrum_hashed_seed_derived_bytes(
  const std::string& seed,
  PQHF16::LegacySeedDerived& seed_derived
)
{
  epee::wipeable_string bytes;
  std::string language;
  if (!crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(seed), bytes, 32, false, language))
  {
    return false;
  }
  if (bytes.size() != 32)
  {
    return false;
  }
  seed_derived.bytes.assign(bytes.data(), bytes.data() + 32);
  return true;
}

static PQHF16::LegacyScalar wallet2_electrum_hashed_spend_secret(
  const PQHF16::LegacySeedDerived& seed_derived
)
{
  PQHF16::LegacyScalar sk_spend = {};
  keccak(seed_derived.bytes.data(), 32, sk_spend.bytes.data(), 32);
  sc_reduce32(sk_spend.bytes.data());
  return sk_spend;
}

int main(
  int argc,
  char** argv
)
{
  if (argc < 2)
  {
    std::cerr << "usage: pq-wallet-seed wallet2_electrum|wallet2_electrum_hashed [the 25 words of a seed]\n";
    return 1;
  }
  if (sodium_init() < 0)
  {
    std::cerr << "no source of random bytes\n";
    return 1;
  }
  const std::string scheme = argv[1];
  std::string seed;
  for (int i = 2; i < argc; ++i)
  {
    if (i > 2)
    {
      seed += ' ';
    }
    seed += argv[i];
  }
  PQHF16::LegacySeedDerived seed_derived = {};
  PQHF16::LegacyScalar sk_spend = {};
  if (scheme == "wallet2_electrum")
  {
    if (seed.empty() && !wallet2_electrum_new_seed(seed))
    {
      std::cerr << "no new seed\n";
      return 1;
    }
    if (!wallet2_electrum_seed_derived_bytes(seed, seed_derived))
    {
      std::cerr << "the seed must be 25 words with a valid checksum\n";
      return 1;
    }
    sk_spend = wallet2_electrum_spend_secret(seed_derived);
    if (!PQHF16::equation_8a_1_spend_key(sk_spend, seed_derived))
    {
      std::cerr << "equation 8a.1 does not hold\n";
      return 1;
    }
  }
  else if (scheme == "wallet2_electrum_hashed")
  {
    if (seed.empty() && !wallet2_electrum_hashed_new_seed(seed))
    {
      std::cerr << "no new seed\n";
      return 1;
    }
    if (!wallet2_electrum_hashed_seed_derived_bytes(seed, seed_derived))
    {
      std::cerr << "the seed must be 25 words with a valid checksum\n";
      return 1;
    }
    sk_spend = wallet2_electrum_hashed_spend_secret(seed_derived);
    if (!PQHF16::equation_8f_1_spend_key(sk_spend, seed_derived))
    {
      std::cerr << "equation 8f.1 does not hold\n";
      return 1;
    }
  }
  else
  {
    std::cerr << "unknown scheme: " << scheme << "\n";
    return 1;
  }
  char seed_derived_hex[65] = {};
  char sk_spend_hex[65] = {};
  sodium_bin2hex(seed_derived_hex, 65, seed_derived.bytes.data(), 32);
  sodium_bin2hex(sk_spend_hex, 65, sk_spend.bytes.data(), 32);
  std::cout << "scheme: " << scheme << "\n";
  std::cout << "seed: " << seed << "\n";
  std::cout << "seed_derived_bytes: " << seed_derived_hex << "\n";
  std::cout << "sk_spend: " << sk_spend_hex << "\n";

  // the view key both schemes use, and the main address; regtest uses the mainnet address format
  PQHF16::LegacyScalar sk_view = {};
  keccak(sk_spend.bytes.data(), 32, sk_view.bytes.data(), 32);
  sc_reduce32(sk_view.bytes.data());
  char sk_view_hex[65] = {};
  sodium_bin2hex(sk_view_hex, 65, sk_view.bytes.data(), 32);
  crypto::secret_key spend_secret, view_secret;
  std::memcpy(&spend_secret, sk_spend.bytes.data(), 32);
  std::memcpy(&view_secret, sk_view.bytes.data(), 32);
  cryptonote::account_public_address address = {};
  crypto::secret_key_to_public_key(spend_secret, address.m_spend_public_key);
  crypto::secret_key_to_public_key(view_secret, address.m_view_public_key);
  std::cout << "sk_view: " << sk_view_hex << "\n";
  std::cout << "address: " << cryptonote::get_account_address_as_str(cryptonote::MAINNET, false, address) << "\n";
  return 0;
}
