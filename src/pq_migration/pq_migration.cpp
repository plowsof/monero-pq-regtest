#include "pq_migration.h"

#include <cstring>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

#include <boost/filesystem.hpp>

#include "crypto/crypto.h"
#include "crypto/hash.h"
extern "C"
{
#include "crypto/crypto-ops.h"
}
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/pq_frozen.h"
#include "mnemonics/electrum-words.h"
#include "ringct/rctOps.h"
#include "string_tools.h"
#include "wipeable_string.h"

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "pq_migration"

namespace pq_migration
{
using namespace PQHF16;

namespace
{
  // the log file: every merge that was applied, in order, so the state comes back after a restart

  const char log_magic[8] = {'P', 'Q', 'M', 'I', 'G', 'L', 'O', '1'};

  void put_u64(std::string& out, std::uint64_t v)
  {
    for (int i = 0; i < 8; ++i)
      out.push_back(static_cast<char>(v >> (8 * i)));
  }
  void put_u8(std::string& out, std::uint8_t v) { out.push_back(static_cast<char>(v)); }
  template <std::size_t N>
  void put_array(std::string& out, const std::array<std::uint8_t, N>& a)
  {
    out.append(reinterpret_cast<const char*>(a.data()), N);
  }
  void put_bytes(std::string& out, const std::vector<std::uint8_t>& v)
  {
    put_u64(out, v.size());
    out.append(reinterpret_cast<const char*>(v.data()), v.size());
  }

  struct reader
  {
    const std::string& in;
    std::size_t pos;
    bool failed;

    bool need(std::size_t n)
    {
      if (failed || in.size() - pos < n)
        failed = true;
      return !failed;
    }
    std::uint64_t u64()
    {
      if (!need(8))
        return 0;
      std::uint64_t v = 0;
      for (int i = 0; i < 8; ++i)
        v |= static_cast<std::uint64_t>(static_cast<unsigned char>(in[pos + i])) << (8 * i);
      pos += 8;
      return v;
    }
    std::uint8_t u8()
    {
      if (!need(1))
        return 0;
      return static_cast<std::uint8_t>(in[pos++]);
    }
    template <std::size_t N>
    void array(std::array<std::uint8_t, N>& a)
    {
      if (!need(N))
        return;
      std::memcpy(a.data(), in.data() + pos, N);
      pos += N;
    }
    void bytes(std::vector<std::uint8_t>& v)
    {
      const std::uint64_t n = u64();
      if (!need(n))
        return;
      v.assign(in.data() + pos, in.data() + pos + n);
      pos += n;
    }
  };

  void put_transaction(std::string& out, const MigrationTransaction& t)
  {
    put_u8(out, static_cast<std::uint8_t>(t.type));
    if (t.type == MigrationTransactionType::time_update)
    {
      put_u64(out, t.time_update.time);
      return;
    }
    const MigrationLegacyOutputTransaction& m = t.legacy_output;
    put_array(out, m.legacy_key_image.bytes);
    put_bytes(out, m.pq_output.owner_commitment.bytes);
    put_bytes(out, m.pq_output.amount_commitment.bytes);
    put_bytes(out, m.pq_output.note.bytes);
    put_u8(out, static_cast<std::uint8_t>(m.path));
    const MigrationProof::Witness& w = m.proof.witness;
    put_u64(out, w.output_index);
    put_array(out, w.output_secret_key.bytes);
    put_u64(out, w.amount);
    put_bytes(out, w.pq_amount_randomness.bytes);
    put_array(out, w.amount_mask.bytes);
    put_u8(out, w.amount_mask_valid);
    put_array(out, w.view_secret_key.bytes);
    put_u8(out, w.tx_key_used);
    put_u8(out, w.tx_aux_key_used);
    put_u8(out, w.view_secret_key_valid);
    put_u8(out, static_cast<std::uint8_t>(w.key_derivation_scheme));
    put_bytes(out, w.seed_derived.bytes);
    put_array(out, w.spend_secret_key.bytes);
    put_u64(out, w.subaddress_major);
    put_u64(out, w.subaddress_minor);
    put_array(out, w.address_secret_key.bytes);
    put_u8(out, w.key_derivation_valid);
  }

  void get_transaction(reader& r, MigrationTransaction& t)
  {
    t = {};
    t.type = static_cast<MigrationTransactionType>(r.u8());
    if (t.type == MigrationTransactionType::time_update)
    {
      t.time_update.time = r.u64();
      return;
    }
    MigrationLegacyOutputTransaction& m = t.legacy_output;
    r.array(m.legacy_key_image.bytes);
    r.bytes(m.pq_output.owner_commitment.bytes);
    r.bytes(m.pq_output.amount_commitment.bytes);
    r.bytes(m.pq_output.note.bytes);
    m.path = static_cast<MigrationPath>(r.u8());
    MigrationProof::Witness& w = m.proof.witness;
    w.output_index = r.u64();
    r.array(w.output_secret_key.bytes);
    w.amount = r.u64();
    r.bytes(w.pq_amount_randomness.bytes);
    r.array(w.amount_mask.bytes);
    w.amount_mask_valid = r.u8() != 0;
    r.array(w.view_secret_key.bytes);
    w.tx_key_used = r.u8() != 0;
    w.tx_aux_key_used = r.u8() != 0;
    w.view_secret_key_valid = r.u8() != 0;
    w.key_derivation_scheme = static_cast<KeyDerivationScheme>(r.u8());
    r.bytes(w.seed_derived.bytes);
    r.array(w.spend_secret_key.bytes);
    w.subaddress_major = static_cast<std::uint32_t>(r.u64());
    w.subaddress_minor = static_cast<std::uint32_t>(r.u64());
    r.array(w.address_secret_key.bytes);
    w.key_derivation_valid = r.u8() != 0;
  }

  template <std::size_t N>
  std::string to_hex(const std::array<std::uint8_t, N>& a)
  {
    return epee::string_tools::buff_to_hex_nodelimer(std::string(reinterpret_cast<const char*>(a.data()), N));
  }
  std::string to_hex(const std::vector<std::uint8_t>& v)
  {
    return epee::string_tools::buff_to_hex_nodelimer(std::string(reinterpret_cast<const char*>(v.data()), v.size()));
  }

  bool parse_key32(const std::string& hex, std::array<std::uint8_t, 32>& out)
  {
    std::string bin;
    if (hex.size() != 64 || !epee::string_tools::parse_hexstr_to_binbuff(hex, bin) || bin.size() != 32)
      return false;
    std::memcpy(out.data(), bin.data(), 32);
    return true;
  }

  template <class T>
  std::array<std::uint8_t, 32> pod32(const T& v)
  {
    static_assert(sizeof(T) == 32, "32 bytes");
    std::array<std::uint8_t, 32> out;
    std::memcpy(out.data(), &v, 32);
    return out;
  }

  template <class T>
  T from32(const std::array<std::uint8_t, 32>& a)
  {
    static_assert(sizeof(T) == 32, "32 bytes");
    T v;
    std::memcpy(&v, a.data(), 32);
    return v;
  }

  const char* status_name(MigrationStatusType t)
  {
    switch (t)
    {
      case MigrationStatusType::spent: return "spent";
      case MigrationStatusType::not_migrated: return "not_migrated";
      case MigrationStatusType::waiting: return "waiting";
      case MigrationStatusType::migrated: return "migrated";
    }
    return "unknown";
  }

  // m = Hs("SubAddr\0" || sk_view || major || minor), as wallet2 makes it
  crypto::secret_key subaddress_secret(const crypto::secret_key& view, std::uint32_t major, std::uint32_t minor)
  {
    char data[8 + 32 + 4 + 4];
    std::memcpy(data, "SubAddr\0", 8);
    std::memcpy(data + 8, &view, 32);
    for (int i = 0; i < 4; ++i)
    {
      data[40 + i] = static_cast<char>(major >> (8 * i));
      data[44 + i] = static_cast<char>(minor >> (8 * i));
    }
    crypto::secret_key m;
    crypto::hash_to_scalar(data, sizeof(data), reinterpret_cast<crypto::ec_scalar&>(m));
    return m;
  }

  crypto::secret_key reduce_keccak(const void* data, std::size_t size)
  {
    crypto::hash h;
    crypto::cn_fast_hash(data, size, h);
    crypto::secret_key out;
    std::memcpy(&out, &h, 32);
    sc_reduce32(reinterpret_cast<unsigned char*>(&out));
    return out;
  }

  // what the scan found for one owned output
  struct owned
  {
    std::uint64_t j;
    crypto::secret_key x;
    crypto::key_image key_image;
    std::uint64_t amount;
    rct::key mask;
    bool mask_valid;
    bool tx_key_used;
    std::uint32_t major;
    std::uint32_t minor;
    crypto::secret_key s;
  };

  // finds the outputs of legacy_state that belong to the keys, the way wallet2 scans
  std::vector<owned> scan(const LegacyState& legacy_state, const crypto::secret_key& spend, const crypto::secret_key& view,
                          std::uint32_t major_max, std::uint32_t minor_max)
  {
    crypto::public_key spend_public;
    crypto::secret_key_to_public_key(spend, spend_public);

    std::unordered_map<crypto::public_key, std::pair<std::uint32_t, std::uint32_t>> subaddresses;
    for (std::uint32_t major = 0; major <= major_max; ++major)
    {
      for (std::uint32_t minor = 0; minor <= minor_max; ++minor)
      {
        if (major == 0 && minor == 0)
        {
          subaddresses[spend_public] = {0, 0};
          continue;
        }
        const crypto::secret_key m = subaddress_secret(view, major, minor);
        const rct::key sub = rct::addKeys(rct::pk2rct(spend_public), rct::scalarmultBase(rct::sk2rct(m)));
        subaddresses[rct::rct2pk(sub)] = {major, minor};
      }
    }

    std::vector<owned> found;
    for (std::uint64_t j = 0; j < legacy_state.outputs.size(); ++j)
    {
      const LegacyOwnedOutput& L = legacy_state.outputs[j];
      const crypto::public_key P = from32<crypto::public_key>(L.owner_commitment.bytes);
      for (int which = 0; which < 2; ++which)
      {
        const bool tx_key = which == 0;
        if (tx_key ? !L.tx_key_valid : !L.tx_aux_key_valid)
          continue;
        const crypto::public_key R = from32<crypto::public_key>(tx_key ? L.tx_key.bytes : L.tx_aux_key.bytes);
        crypto::key_derivation D;
        if (!crypto::generate_key_derivation(R, view, D))
          continue;
        crypto::public_key candidate;
        if (!crypto::derive_subaddress_public_key(P, D, L.index, candidate))
          continue;
        const auto it = subaddresses.find(candidate);
        if (it == subaddresses.end())
          continue;

        owned o = {};
        o.j = j;
        o.tx_key_used = tx_key;
        o.major = it->second.first;
        o.minor = it->second.second;
        o.s = spend;
        if (o.major != 0 || o.minor != 0)
        {
          const crypto::secret_key m = subaddress_secret(view, o.major, o.minor);
          sc_add(reinterpret_cast<unsigned char*>(&o.s), reinterpret_cast<const unsigned char*>(&spend),
                 reinterpret_cast<const unsigned char*>(&m));
        }
        crypto::ec_scalar k;
        crypto::derivation_to_scalar(D, L.index, k);
        sc_add(reinterpret_cast<unsigned char*>(&o.x), reinterpret_cast<const unsigned char*>(&k),
               reinterpret_cast<const unsigned char*>(&o.s));
        crypto::generate_key_image(P, o.x, o.key_image);

        if (L.open_amount_valid)
        {
          o.amount = L.open_amount;
          o.mask_valid = false;
        }
        else if (L.amount_commitment_valid)
        {
          rct::ecdhTuple t = {};
          const bool short_form = L.encrypted_amount_valid;
          if (short_form)
            std::memcpy(t.amount.bytes, L.encrypted_amount.bytes.data(), 8);
          else
          {
            std::memcpy(t.mask.bytes, L.encrypted_mask_long.bytes.data(), 32);
            std::memcpy(t.amount.bytes, L.encrypted_amount_long.bytes.data(), 32);
          }
          rct::key shared;
          std::memcpy(shared.bytes, &k, 32);
          rct::ecdhDecode(t, shared, short_form);
          o.amount = rct::h2d(t.amount);
          o.mask = t.mask;
          o.mask_valid = true;
          rct::key commitment;
          std::memcpy(commitment.bytes, L.amount_commitment.bytes.data(), 32);
          if (!rct::equalKeys(rct::commit(o.amount, o.mask), commitment))
            break;
        }
        else
          break;
        found.push_back(o);
        break;
      }
    }
    return found;
  }

  void read_legacy_tx(const cryptonote::transaction& tx, LegacyState& state)
  {
    for (const cryptonote::txin_v& in : tx.vin)
    {
      if (in.type() == typeid(cryptonote::txin_to_key))
      {
        LegacyKeyImage ki;
        ki.bytes = pod32(boost::get<cryptonote::txin_to_key>(in).k_image);
        state.used_key_images.push_back(ki);
      }
    }

    const crypto::public_key tx_key = cryptonote::get_tx_pub_key_from_extra(tx);
    const std::vector<crypto::public_key> aux = cryptonote::get_additional_tx_pub_keys_from_extra(tx);
    const std::uint8_t rct_type = tx.version >= 2 ? tx.rct_signatures.type : 0;
    const bool short_form = rct_type == rct::RCTTypeBulletproof2 || rct_type == rct::RCTTypeCLSAG
                         || rct_type == rct::RCTTypeBulletproofPlus;

    for (std::size_t i = 0; i < tx.vout.size(); ++i)
    {
      LegacyOwnedOutput L = {};
      crypto::public_key P;
      if (!cryptonote::get_output_public_key(tx.vout[i], P))
        continue;
      L.owner_commitment.bytes = pod32(P);
      L.index = i;
      L.tx_key.bytes = pod32(tx_key);
      L.tx_key_valid = tx_key != crypto::null_pkey;
      if (i < aux.size())
      {
        L.tx_aux_key.bytes = pod32(aux[i]);
        L.tx_aux_key_valid = true;
      }
      if (rct_type == rct::RCTTypeNull)
      {
        L.open_amount = tx.vout[i].amount;
        L.open_amount_valid = true;
      }
      else if (i < tx.rct_signatures.ecdhInfo.size() && i < tx.rct_signatures.outPk.size())
      {
        const rct::ecdhTuple& e = tx.rct_signatures.ecdhInfo[i];
        if (short_form)
        {
          std::memcpy(L.encrypted_amount.bytes.data(), e.amount.bytes, 8);
          L.encrypted_amount_valid = true;
        }
        else
        {
          std::memcpy(L.encrypted_mask_long.bytes.data(), e.mask.bytes, 32);
          std::memcpy(L.encrypted_amount_long.bytes.data(), e.amount.bytes, 32);
          L.encrypted_mask_and_amount_long_valid = true;
        }
        std::memcpy(L.amount_commitment.bytes.data(), tx.rct_signatures.outPk[i].mask.bytes, 32);
        L.amount_commitment_valid = true;
      }
      state.outputs.push_back(L);
    }
  }
}

manager::manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay)
  : m_core(core)
  , m_log_path((boost::filesystem::path(data_dir) / "pq_migration.log").string())
  , m_loaded(false)
  , m_legacy_height(0)
  , m_top_timestamp(0)
  , m_migration_state()
  , m_pq_state()
{
  MigrationConfig::delay = delay;
}

bool manager::refresh_legacy_state(std::string& error)
{
  try
  {
    cryptonote::Blockchain& chain = m_core.get_blockchain_storage();
    const std::uint64_t height = chain.get_current_blockchain_height();
    const std::string top = epee::string_tools::pod_to_hex(chain.get_tail_id());
    if (height == m_legacy_height && top == m_legacy_top)
      return true;

    // the outputs in chain order: each block's miner tx, then its txs
    LegacyState state;
    std::uint64_t timestamp = 0;
    for (std::uint64_t h = 0; h < height; ++h)
    {
      const cryptonote::block b = chain.get_db().get_block_from_height(h);
      timestamp = b.timestamp;
      read_legacy_tx(b.miner_tx, state);
      for (const crypto::hash& tx_hash : b.tx_hashes)
      {
        cryptonote::transaction tx;
        if (!chain.get_db().get_pruned_tx(tx_hash, tx))
        {
          error = "missing tx " + epee::string_tools::pod_to_hex(tx_hash);
          return false;
        }
        read_legacy_tx(tx, state);
      }
    }
    m_legacy_state = std::move(state);
    m_legacy_height = height;
    m_legacy_top = top;
    m_top_timestamp = timestamp;
    return true;
  }
  catch (const std::exception& e)
  {
    error = std::string("reading the chain failed: ") + e.what();
    return false;
  }
}

bool manager::apply(const std::vector<MigrationTransaction>& transactions, bool write_log)
{
  if (!apply_migration_transactions(m_legacy_state, m_migration_state, m_pq_state, transactions))
    return false;

  std::vector<crypto::key_image> freeze;
  for (const MigrationTransaction& t : transactions)
    if (t.type == MigrationTransactionType::legacy_output)
      freeze.push_back(from32<crypto::key_image>(t.legacy_output.legacy_key_image.bytes));
  if (!freeze.empty() && !pq_frozen::add(freeze))
    MERROR("PQ migration: failed to write the frozen key images");

  if (write_log)
  {
    std::string out;
    put_u64(out, transactions.size());
    for (const MigrationTransaction& t : transactions)
      put_transaction(out, t);
    std::ofstream f(m_log_path, std::ios::binary | std::ios::app);
    const bool fresh = f.tellp() == 0;
    if (fresh)
      f.write(log_magic, sizeof(log_magic));
    f.write(out.data(), out.size());
    if (!f)
      MERROR("PQ migration: failed to write " << m_log_path);
  }
  return true;
}

bool manager::load_log(std::string& error)
{
  std::ifstream f(m_log_path, std::ios::binary);
  if (!f)
    return true;
  const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  if (data.size() < sizeof(log_magic) || std::memcmp(data.data(), log_magic, sizeof(log_magic)) != 0)
  {
    error = m_log_path + " is not a PQ migration log";
    return false;
  }
  reader r{data, sizeof(log_magic), false};
  std::uint64_t merges = 0;
  while (r.pos < data.size())
  {
    const std::uint64_t count = r.u64();
    if (r.failed || count > data.size())
      break;
    std::vector<MigrationTransaction> transactions(count);
    for (MigrationTransaction& t : transactions)
      get_transaction(r, t);
    if (r.failed)
      break;
    if (!apply(transactions, false))
      MWARNING("PQ migration: merge " << merges << " of the log is refused now, skipped");
    ++merges;
  }
  if (r.failed)
  {
    error = m_log_path + " is cut short or damaged";
    return false;
  }
  MGINFO("PQ migration: replayed " << merges << " merges from " << m_log_path);
  return true;
}

void manager::chain_time_update()
{
  if (m_top_timestamp <= m_migration_state.time)
    return;
  MigrationTransaction t = {};
  t.type = MigrationTransactionType::time_update;
  t.time_update.time = m_top_timestamp;
  apply({t}, true);
}

bool manager::prepare(std::string& error)
{
  if (!refresh_legacy_state(error))
    return false;
  if (!m_loaded)
  {
    if (!load_log(error))
      return false;
    m_loaded = true;
  }
  chain_time_update();
  return true;
}

bool manager::migrate(const migrate_request& request, std::vector<migrate_item>& items, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;

  // the keys, and for the seed path what the seed gives
  crypto::secret_key spend, view;
  std::vector<std::uint8_t> seed_derived;
  if (request.path == MigrationPath::seed)
  {
    epee::wipeable_string bytes;
    std::string language;
    if (!crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(request.seed), bytes, 32, false, language)
        || bytes.size() != 32)
    {
      error = "the seed must be 25 words with a valid checksum";
      return false;
    }
    seed_derived.assign(bytes.data(), bytes.data() + 32);
    // wallet2_electrum_hashed: sk_spend = reduce(Keccak256(seed_derived_bytes)), sk_view = reduce(Keccak256(sk_spend))
    spend = reduce_keccak(seed_derived.data(), 32);
    view = reduce_keccak(&spend, 32);
  }
  else
  {
    std::array<std::uint8_t, 32> s, v;
    if (!parse_key32(request.spend_secret_key, s) || !parse_key32(request.view_secret_key, v))
    {
      error = "spend_secret_key and view_secret_key must be 64 hex characters each";
      return false;
    }
    spend = from32<crypto::secret_key>(s);
    view = from32<crypto::secret_key>(v);
    if (sc_check(reinterpret_cast<const unsigned char*>(&spend)) != 0
        || sc_check(reinterpret_cast<const unsigned char*>(&view)) != 0)
    {
      error = "the secret keys must be reduced scalars";
      return false;
    }
  }

  std::vector<std::uint8_t> owner_commitment;
  if (!request.pq_owner_commitment.empty())
  {
    std::string bin;
    if (!epee::string_tools::parse_hexstr_to_binbuff(request.pq_owner_commitment, bin) || bin.empty())
    {
      error = "pq_owner_commitment must be hex";
      return false;
    }
    owner_commitment.assign(bin.begin(), bin.end());
  }

  std::unordered_set<crypto::key_image> only;
  for (const std::string& hex : request.key_images)
  {
    std::array<std::uint8_t, 32> a;
    if (!parse_key32(hex, a))
    {
      error = "bad key image: " + hex;
      return false;
    }
    only.insert(from32<crypto::key_image>(a));
  }

  const std::vector<owned> found = scan(m_legacy_state, spend, view, request.subaddress_major_max, request.subaddress_minor_max);
  for (const owned& o : found)
  {
    if (!only.empty() && only.count(o.key_image) == 0)
      continue;

    LegacyKeyImage I;
    I.bytes = pod32(o.key_image);
    const MigrationStatus before = migration_status(m_legacy_state, m_migration_state, I);
    if (before.type == MigrationStatusType::spent)
      continue;

    migrate_item item = {};
    item.key_image = to_hex(I.bytes);
    item.amount = o.amount;
    item.output_index = o.j;
    item.subaddress_major = o.major;
    item.subaddress_minor = o.minor;

    if (before.type == MigrationStatusType::migrated)
    {
      item.reason = "already migrated";
      items.push_back(item);
      continue;
    }

    std::vector<bool> in_pool;
    if (m_core.are_key_images_spent_in_pool({o.key_image}, in_pool) && !in_pool.empty() && in_pool[0])
    {
      item.reason = "a legacy spend of this output is in the pool";
      items.push_back(item);
      continue;
    }

    MigrationTransaction t = {};
    t.type = MigrationTransactionType::legacy_output;
    MigrationLegacyOutputTransaction& m = t.legacy_output;
    m.legacy_key_image = I;
    m.path = request.path;

    if (owner_commitment.empty())
    {
      m.pq_output.owner_commitment.bytes.resize(32);
      crypto::generate_random_bytes_thread_safe(32, m.pq_output.owner_commitment.bytes.data());
    }
    else
      m.pq_output.owner_commitment.bytes = owner_commitment;

    MigrationProof::Witness w = {};
    w.output_index = o.j;
    w.output_secret_key.bytes = pod32(o.x);
    w.amount = o.amount;
    w.pq_amount_randomness.bytes.resize(32);
    crypto::generate_random_bytes_thread_safe(32, w.pq_amount_randomness.bytes.data());
    w.amount_mask.bytes = pod32(o.mask);
    w.amount_mask_valid = o.mask_valid;

    // equation 11: the hash commitment of pq_hf16_monero.cpp
    {
      unsigned char input[20 + 8 + 32] = {};
      std::memcpy(input, "pq_amount_commitment", 20);
      for (int i = 0; i < 8; ++i)
        input[20 + i] = static_cast<unsigned char>(o.amount >> (8 * i));
      std::memcpy(input + 28, w.pq_amount_randomness.bytes.data(), 32);
      crypto::hash h;
      crypto::cn_fast_hash(input, sizeof(input), h);
      m.pq_output.amount_commitment.bytes.assign(reinterpret_cast<const std::uint8_t*>(&h),
                                                 reinterpret_cast<const std::uint8_t*>(&h) + 32);
    }

    if (request.path != MigrationPath::spend_key)
    {
      w.view_secret_key.bytes = pod32(view);
      w.tx_key_used = o.tx_key_used;
      w.tx_aux_key_used = !o.tx_key_used;
      w.view_secret_key_valid = true;
    }
    if (request.path == MigrationPath::seed)
    {
      w.key_derivation_scheme = KeyDerivationScheme::wallet2_electrum_hashed;
      w.seed_derived.bytes = seed_derived;
      w.spend_secret_key.bytes = pod32(spend);
      w.subaddress_major = o.major;
      w.subaddress_minor = o.minor;
      w.address_secret_key.bytes = pod32(o.s);
      w.key_derivation_valid = true;
    }

    MigrationProof::Statement statement = {};
    statement.legacy_key_image = I;
    statement.pq_output = m.pq_output;
    statement.path = m.path;
    if (!MigrationProof::prove(m_legacy_state, statement, w, m.proof))
    {
      item.reason = "the witness does not satisfy the migration relation";
      items.push_back(item);
      continue;
    }

    item.pq_owner_commitment = to_hex(m.pq_output.owner_commitment.bytes);
    item.pq_amount_commitment = to_hex(m.pq_output.amount_commitment.bytes);
    item.pq_amount_randomness = to_hex(w.pq_amount_randomness.bytes);
    if (apply({t}, true))
      item.accepted = true;
    else
      item.reason = before.type == MigrationStatusType::waiting ? "already waiting; only the seed path can replace it"
                                                                : "refused by the migration state";
    items.push_back(item);
  }
  return true;
}

bool manager::status(const std::vector<std::string>& key_images, std::vector<status_item>& items, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  for (const std::string& hex : key_images)
  {
    LegacyKeyImage I;
    if (!parse_key32(hex, I.bytes))
    {
      error = "bad key image: " + hex;
      return false;
    }
    const MigrationStatus s = migration_status(m_legacy_state, m_migration_state, I);
    status_item item = {};
    item.key_image = hex;
    item.status = status_name(s.type);
    item.waiting_time_left = s.waiting_time_left;
    item.pq_owner_commitment = to_hex(s.pq_output.owner_commitment.bytes);
    item.pq_amount_commitment = to_hex(s.pq_output.amount_commitment.bytes);
    items.push_back(item);
  }
  return true;
}

bool manager::time_update(std::uint64_t time, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  MigrationTransaction t = {};
  t.type = MigrationTransactionType::time_update;
  t.time_update.time = time;
  if (!apply({t}, true))
  {
    error = "refused: the time can only go forward (now " + std::to_string(m_migration_state.time) + ")";
    return false;
  }
  return true;
}

bool manager::get_info(info& result, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  result.height = m_legacy_height;
  result.legacy_outputs = m_legacy_state.outputs.size();
  result.legacy_used_key_images = m_legacy_state.used_key_images.size();
  result.merges = m_migration_state.applied_migration_transactions.size();
  result.migrated = m_migration_state.migrated_key_images.size();
  result.pq_outputs = m_pq_state.outputs.size();
  result.frozen = pq_frozen::size();
  result.time = m_migration_state.time;
  result.delay = MigrationConfig::delay;
  return true;
}
}
