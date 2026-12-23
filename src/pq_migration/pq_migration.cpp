#include "pq_migration.h"
#include "blake2s.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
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

  const char log_magic[8] = {'P', 'Q', 'M', 'I', 'G', 'L', 'O', '5'};
  // log records: a migration merge, a PQ merge (transfers), a rollback, a block proof that covers transfers
  const std::uint8_t record_migration = 0, record_pq = 1, record_rollback = 2, record_cover = 3;

  // a covered transfer keeps, in place of its proof, these 8 bytes and the Keccak of the block proof that covers it
  const char cover_ref_magic[8] = {'P', 'Q', 'C', 'O', 'V', 'E', 'R', '1'};
  const std::size_t cover_ref_size = sizeof(cover_ref_magic) + 32;

  bool is_cover_ref(const std::vector<std::uint8_t>& proof)
  {
    return proof.size() == cover_ref_size && std::memcmp(proof.data(), cover_ref_magic, sizeof(cover_ref_magic)) == 0;
  }

  std::vector<std::uint8_t> make_cover_ref(const std::array<std::uint8_t, 32>& id)
  {
    std::vector<std::uint8_t> ref(cover_ref_magic, cover_ref_magic + sizeof(cover_ref_magic));
    ref.insert(ref.end(), id.begin(), id.end());
    return ref;
  }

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
    put_u64(out, m.amount);
    put_bytes(out, m.amount_randomness.bytes);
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
    put_bytes(out, m.proof.zk_proof);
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
    m.amount = r.u64();
    r.bytes(m.amount_randomness.bytes);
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
    r.bytes(m.proof.zk_proof);
  }

  void put_pq_transaction(std::string& out, const PQTransaction& t)
  {
    put_u8(out, static_cast<std::uint8_t>(t.type));
    const PQTransferTransaction& x = t.transfer;
    put_u64(out, x.key_images.size());
    for (const PQKeyImage& k : x.key_images)
      put_bytes(out, k.bytes);
    put_u64(out, x.outputs.size());
    for (const PQOwnedOutput& o : x.outputs)
    {
      put_bytes(out, o.owner_commitment.bytes);
      put_bytes(out, o.amount_commitment.bytes);
      put_bytes(out, o.note.bytes);
    }
    put_u64(out, x.fee);
    put_bytes(out, x.proof);
  }

  void get_pq_transaction(reader& r, PQTransaction& t)
  {
    t = {};
    t.type = static_cast<PQTransactionType>(r.u8());
    PQTransferTransaction& x = t.transfer;
    const std::uint64_t n_in = r.u64();
    if (r.failed || n_in > 1024)
    {
      r.failed = true;
      return;
    }
    x.key_images.resize(n_in);
    for (PQKeyImage& k : x.key_images)
      r.bytes(k.bytes);
    const std::uint64_t n_out = r.u64();
    if (r.failed || n_out > 1024)
    {
      r.failed = true;
      return;
    }
    x.outputs.resize(n_out);
    for (PQOwnedOutput& o : x.outputs)
    {
      r.bytes(o.owner_commitment.bytes);
      r.bytes(o.amount_commitment.bytes);
      r.bytes(o.note.bytes);
    }
    x.fee = r.u64();
    r.bytes(x.proof);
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

  template <std::size_t N>
  bool parse_key(const std::string& hex, std::array<std::uint8_t, N>& out)
  {
    std::string bin;
    if (hex.size() != 2 * N || !epee::string_tools::parse_hexstr_to_binbuff(hex, bin) || bin.size() != N)
      return false;
    std::memcpy(out.data(), bin.data(), N);
    return true;
  }

  bool parse_key32(const std::string& hex, std::array<std::uint8_t, 32>& out)
  {
    return parse_key(hex, out);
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

  // what a block paid its miner, less the fees in it, is new coins. Not the chain's own already_generated_coins: that
  // one stops at 2^64 atomic units, which Monero has passed
  void count_miner_tx(const cryptonote::transaction& miner_tx, LegacyState& state)
  {
    for (const cryptonote::tx_out& out : miner_tx.vout)
      state.supply += out.amount;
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

  // the Merkle tree of legacy outputs; must match pq-zk/relation/src/lib.rs

  typedef std::array<std::uint8_t, 32> node32;
  const std::size_t merkle_depth = 32;

  node32 keccak_of(const std::string& data)
  {
    crypto::hash h;
    crypto::cn_fast_hash(data.data(), data.size(), h);
    node32 out;
    std::memcpy(out.data(), &h, 32);
    return out;
  }

  node32 hash_pair(const node32& a, const node32& b)
  {
    std::string data(reinterpret_cast<const char*>(a.data()), 32);
    data.append(reinterpret_cast<const char*>(b.data()), 32);
    return keccak_of(data);
  }

  const std::vector<node32>& zero_hashes()
  {
    static const std::vector<node32> zeros = [] {
      std::vector<node32> z(merkle_depth + 1);
      z[0].fill(0);
      for (std::size_t i = 0; i < merkle_depth; ++i)
        z[i + 1] = hash_pair(z[i], z[i]);
      return z;
    }();
    return zeros;
  }

  node32 leaf_hash(const LegacyOwnedOutput& l)
  {
    const std::uint8_t flags = (l.amount_commitment_valid ? 1 : 0) | (l.open_amount_valid ? 2 : 0)
                             | (l.tx_key_valid ? 4 : 0) | (l.tx_aux_key_valid ? 8 : 0)
                             | (l.encrypted_amount_valid ? 16 : 0) | (l.encrypted_mask_and_amount_long_valid ? 32 : 0);
    std::string b = "pq_leaf";
    put_array(b, l.owner_commitment.bytes);
    put_u8(b, flags);
    put_array(b, l.amount_commitment.bytes);
    put_u64(b, l.open_amount);
    put_array(b, l.tx_key.bytes);
    put_array(b, l.tx_aux_key.bytes);
    put_u64(b, l.index);
    b.append(reinterpret_cast<const char*>(l.encrypted_amount.bytes.data()), 8);
    put_array(b, l.encrypted_mask_long.bytes);
    put_array(b, l.encrypted_amount_long.bytes);
    return keccak_of(b);
  }

  // the PQ output tree hashes with BLAKE2s (pq-zk/relation/src/transfer.rs): empty leaves of zero, nodes H(NODE; l, r)
  pq32 pq_node(const pq32& a, const pq32& b)
  {
    return pq_blake2s::node_bytes(a, b);
  }

  const std::vector<pq32>& pq_zero_hashes()
  {
    static const std::vector<pq32> zeros = [] {
      std::vector<pq32> z(merkle_depth + 1);
      z[0].fill(0);
      for (std::size_t i = 0; i < merkle_depth; ++i)
        z[i + 1] = pq_node(z[i], z[i]);
      return z;
    }();
    return zeros;
  }

  // an append-only tree: the left siblings on the way up, and the number of leaves. PQ: the PQ output tree's BLAKE2s
  // nodes; otherwise the legacy tree's Keccak nodes (the migration proof checks them). Both are 32 bytes.
  template <class Node, bool PQ = false>
  struct frontier
  {
    std::vector<Node> branch = std::vector<Node>(merkle_depth);
    std::uint64_t size = 0;

    Node pair(const Node& a, const Node& b) const
    {
      return PQ ? pq_node(a, b) : hash_pair(a, b);
    }

    const std::vector<Node>& zeros() const
    {
      return PQ ? pq_zero_hashes() : zero_hashes();
    }

    void append(Node node)
    {
      ++size;
      std::uint64_t s = size;
      for (std::size_t h = 0; h < merkle_depth; ++h)
      {
        if (s & 1)
        {
          branch[h] = node;
          return;
        }
        node = pair(branch[h], node);
        s >>= 1;
      }
    }

    Node root() const
    {
      Node node = zeros()[0];
      std::uint64_t s = size;
      for (std::size_t h = 0; h < merkle_depth; ++h)
      {
        node = (s & 1) ? pair(branch[h], node) : pair(node, zeros()[h]);
        s >>= 1;
      }
      return node;
    }
  };

  // the witness JSON that pq-prove reads (pq-zk/script/src/lib.rs)
  struct json_object
  {
    std::ostringstream o;
    bool first = true;
    json_object() { o << "{"; }
    void key(const char* k) { o << (first ? "" : ",") << "\"" << k << "\":"; first = false; }
    void hex(const char* k, const std::string& h) { key(k); o << "\"" << h << "\""; }
    template <std::size_t N> void hex(const char* k, const std::array<std::uint8_t, N>& a) { hex(k, to_hex(a)); }
    void num(const char* k, std::uint64_t v) { key(k); o << v; }
    void flag(const char* k, bool v) { key(k); o << (v ? "true" : "false"); }
    void raw(const char* k, const std::string& v) { key(k); o << v; }
    std::string str() { return o.str() + "}"; }
  };

  std::string witness_json(const MigrationProof::Statement& st, const MigrationProof::Witness& w,
                           const LegacyOwnedOutput& l, const std::vector<node32>& path, const node32& root)
  {
    json_object out;
    {
      json_object s;
      s.hex("legacy_key_image", st.legacy_key_image.bytes);
      s.hex("pq_owner_commitment", to_hex(st.pq_output.owner_commitment.bytes));
      s.hex("pq_amount_commitment", to_hex(st.pq_output.amount_commitment.bytes));
      s.num("path", static_cast<std::uint64_t>(st.path));
      out.raw("statement", s.str());
    }
    json_object o;
    o.hex("owner_commitment", l.owner_commitment.bytes);
    o.hex("amount_commitment", l.amount_commitment.bytes);
    o.flag("amount_commitment_valid", l.amount_commitment_valid);
    o.num("open_amount", l.open_amount);
    o.flag("open_amount_valid", l.open_amount_valid);
    o.hex("tx_key", l.tx_key.bytes);
    o.flag("tx_key_valid", l.tx_key_valid);
    o.hex("tx_aux_key", l.tx_aux_key.bytes);
    o.flag("tx_aux_key_valid", l.tx_aux_key_valid);
    o.num("index", l.index);
    o.hex("encrypted_amount", l.encrypted_amount.bytes);
    o.flag("encrypted_amount_valid", l.encrypted_amount_valid);
    o.hex("encrypted_mask_long", l.encrypted_mask_long.bytes);
    o.hex("encrypted_amount_long", l.encrypted_amount_long.bytes);
    o.flag("encrypted_mask_and_amount_long_valid", l.encrypted_mask_and_amount_long_valid);
    std::string siblings = "[";
    for (std::size_t i = 0; i < path.size(); ++i)
      siblings += (i ? ",\"" : "\"") + to_hex(path[i]) + "\"";
    siblings += "]";
    json_object wj;
    wj.raw("output", o.str());
    wj.num("leaf_index", w.output_index);
    wj.raw("merkle_path", siblings);
    wj.hex("output_secret_key", w.output_secret_key.bytes);
    wj.num("amount", w.amount);
    wj.hex("pq_amount_randomness", to_hex(w.pq_amount_randomness.bytes));
    wj.hex("amount_mask", w.amount_mask.bytes);
    wj.flag("amount_mask_valid", w.amount_mask_valid);
    wj.hex("view_secret_key", w.view_secret_key.bytes);
    wj.flag("tx_key_used", w.tx_key_used);
    wj.flag("tx_aux_key_used", w.tx_aux_key_used);
    wj.flag("view_secret_key_valid", w.view_secret_key_valid);
    wj.num("key_derivation_scheme", static_cast<std::uint64_t>(w.key_derivation_scheme));
    wj.hex("seed_derived", to_hex(w.seed_derived.bytes));
    wj.hex("spend_secret_key", w.spend_secret_key.bytes);
    wj.num("subaddress_major", w.subaddress_major);
    wj.num("subaddress_minor", w.subaddress_minor);
    wj.hex("address_secret_key", w.address_secret_key.bytes);
    wj.flag("key_derivation_valid", w.key_derivation_valid);
    out.raw("witness", wj.str());
    out.hex("legacy_root", root);
    return out.str();
  }
}

namespace
{
  // a leaf of the PQ output tree: H(LEAF; owner commitment, amount commitment), BLAKE2s
  pq32 pq_leaf(const PQOwnedOutput& o)
  {
    if (o.owner_commitment.bytes.size() != 32 || o.amount_commitment.bytes.size() != 32)
      return pq32{};
    return pq_blake2s::leaf_bytes(o.owner_commitment.bytes.data(), o.amount_commitment.bytes.data());
  }

  // what a transfer proof commits to for its notes: Keccak256("pq_notes" || for each output: len LE8 || note)
  pq32 notes_hash(const std::vector<PQOwnedOutput>& outputs)
  {
    std::string b = "pq_notes";
    for (const PQOwnedOutput& o : outputs)
    {
      put_u64(b, o.note.bytes.size());
      b.append(o.note.bytes.begin(), o.note.bytes.end());
    }
    const node32 h = keccak_of(b);
    pq32 out;
    std::memcpy(out.data(), h.data(), 32);
    return out;
  }

  bool scheme_from_name(const std::string& name, KeyDerivationScheme& scheme)
  {
    static const std::pair<const char*, KeyDerivationScheme> names[] = {
      {"wallet2_electrum", KeyDerivationScheme::wallet2_electrum},
      {"ledger", KeyDerivationScheme::ledger},
      {"mymonero", KeyDerivationScheme::mymonero},
      {"trezor", KeyDerivationScheme::trezor},
      {"polyseed", KeyDerivationScheme::polyseed},
      {"wallet2_electrum_hashed", KeyDerivationScheme::wallet2_electrum_hashed},
      {"cake", KeyDerivationScheme::cake},
    };
    for (const auto& n : names)
      if (name == n.first)
      {
        scheme = n.second;
        return true;
      }
    return false;
  }

  std::uint64_t count_zk_migrations(const MigrationState& state)
  {
    std::uint64_t n = 0;
    for (const std::vector<MigrationTransaction>& merge : state.applied_migration_transactions)
      for (const MigrationTransaction& t : merge)
        if (t.type == MigrationTransactionType::legacy_output && !t.legacy_output.proof.zk_proof.empty())
          ++n;
    return n;
  }

  std::uint64_t count_transfers(const PQState& state)
  {
    std::uint64_t n = 0;
    for (const std::vector<PQTransaction>& merge : state.applied_transactions)
      for (const PQTransaction& t : merge)
        if (t.type == PQTransactionType::transfer)
          ++n;
    return n;
  }
}

manager* g_manager = nullptr;

manager::manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay, const std::string& verifier,
                 bool require_zk)
  : m_core(core)
  , m_log_path((boost::filesystem::path(data_dir) / "pq_migration.log").string())
  , m_loaded(false)
  , m_legacy_state()
  , m_legacy_height(0)
  , m_top_timestamp(0)
  , m_data_dir(data_dir)
  , m_verifier(verifier)
  , m_require_zk(require_zk)
  , m_zk_migrations(0)
  , m_pq_transfers(0)
  , m_last_verify_ms(0)
  , m_migration_state()
  , m_pq_state()
{
  m_root.fill(0);
  MigrationConfig::delay = delay;
  g_manager = this;
  MigrationProof::zk_verify_hook = &manager::zk_hook;
  PQTransferProof::verify_hook = &manager::transfer_hook;
  refresh_pq_tree(m_pq_state.outputs);
}

manager::~manager()
{
  if (g_manager == this)
  {
    g_manager = nullptr;
    MigrationProof::zk_verify_hook = nullptr;
    PQTransferProof::verify_hook = nullptr;
  }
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

    // the outputs in chain order: each block's miner tx, then its txs; the Merkle root after every block
    LegacyState state = {};
    std::uint64_t timestamp = 0;
    frontier<node32> tree;
    std::vector<node32> leaves;
    std::set<node32> roots;
    for (std::uint64_t h = 0; h < height; ++h)
    {
      const cryptonote::block b = chain.get_db().get_block_from_height(h);
      timestamp = b.timestamp;
      count_miner_tx(b.miner_tx, state);
      read_legacy_tx(b.miner_tx, state);
      for (const crypto::hash& tx_hash : b.tx_hashes)
      {
        cryptonote::transaction tx;
        if (!chain.get_db().get_pruned_tx(tx_hash, tx))
        {
          error = "missing tx " + epee::string_tools::pod_to_hex(tx_hash);
          return false;
        }
        state.supply -= cryptonote::get_tx_fee(tx);
        read_legacy_tx(tx, state);
      }
      while (leaves.size() < state.outputs.size())
      {
        leaves.push_back(leaf_hash(state.outputs[leaves.size()]));
        tree.append(leaves.back());
      }
      roots.insert(tree.root());
    }
    m_leaves = std::move(leaves);
    m_known_roots = std::move(roots);
    m_root = tree.root();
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

std::vector<node32> manager::merkle_path(std::uint64_t index) const
{
  std::vector<node32> path;
  std::vector<node32> level = m_leaves;
  for (std::size_t h = 0; h < merkle_depth; ++h)
  {
    const std::uint64_t sibling = index ^ 1;
    path.push_back(sibling < level.size() ? level[sibling] : zero_hashes()[h]);
    std::vector<node32> up((level.size() + 1) / 2);
    for (std::size_t i = 0; i < up.size(); ++i)
      up[i] = hash_pair(level[2 * i], 2 * i + 1 < level.size() ? level[2 * i + 1] : zero_hashes()[h]);
    level.swap(up);
    index >>= 1;
  }
  return path;
}

bool manager::run_verifier_lines(const std::vector<std::uint8_t>& proof, std::vector<std::string>& result,
                                 bool& aggregate, std::uint64_t& ms, std::string& error)
{
  if (m_verifier.find('\'') != std::string::npos || m_data_dir.find('\'') != std::string::npos)
  {
    error = "the verifier path and the data directory must not contain a quote";
    return false;
  }
  const std::string file = (boost::filesystem::path(m_data_dir) / "pq_proof.tmp").string();
  {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(proof.data()), proof.size());
    if (!out)
    {
      error = "cannot write " + file;
      return false;
    }
  }
  const std::string command = "'" + m_verifier + "' '" + file + "' 2>&1";
  const auto start = std::chrono::steady_clock::now();
  FILE* pipe = popen(command.c_str(), "r");
  if (!pipe)
  {
    error = "cannot run " + m_verifier;
    return false;
  }
  std::string output;
  char buffer[512];
  while (fgets(buffer, sizeof(buffer), pipe))
    output += buffer;
  const int status = pclose(pipe);
  ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
  boost::system::error_code ec;
  boost::filesystem::remove(file, ec);

  // OK, OKB, OKT: one proved statement each; OKA <n>: an aggregate of the n lines before it; FAIL: refused.
  // The result is the last of these lines.
  std::vector<std::string> proved;
  std::string last;
  std::istringstream lines(output);
  for (std::string l; std::getline(lines, l);)
  {
    const bool statement = l.compare(0, 3, "OK ") == 0 || l.compare(0, 4, "OKB ") == 0 || l.compare(0, 4, "OKT ") == 0;
    if (statement)
      proved.push_back(l);
    if (statement || l.compare(0, 4, "OKA ") == 0 || l.compare(0, 5, "FAIL ") == 0)
      last = l;
  }
  if (status != 0 || last.compare(0, 2, "OK") != 0)
  {
    error = "the proof does not verify: " + (last.empty() ? output.substr(0, 300) : last);
    return false;
  }
  aggregate = last.compare(0, 4, "OKA ") == 0;
  result.clear();
  if (aggregate)
  {
    std::istringstream fields(last.substr(4));
    std::size_t n = 0;
    if (!(fields >> n) || n == 0 || n != proved.size())
    {
      error = "cannot read the verifier output: " + last.substr(0, 300);
      return false;
    }
    result = proved;
  }
  else
    result.push_back(last);
  return true;
}

bool manager::parse_migration_line(const std::string& line, proved_migration& proved)
{
  proved = {};
  proved.batch = line.compare(0, 4, "OKB ") == 0;
  if (!proved.batch && line.compare(0, 3, "OK ") != 0)
    return false;
  std::istringstream fields(line.substr(proved.batch ? 4 : 3));
  std::string root_hex;
  std::size_t n = 1;
  bool ok = static_cast<bool>(fields >> root_hex) && parse_key32(root_hex, proved.root);
  if (ok && proved.batch)
  {
    std::string notes_hex;
    ok = static_cast<bool>(fields >> notes_hex >> n) && parse_key(notes_hex, proved.notes_hash) && n >= 1 && n <= 64;
  }
  for (std::size_t i = 0; ok && i < n; ++i)
  {
    std::string ki_hex, owner_hex, amount_hex;
    unsigned path = 0;
    pq32 owner, amount;
    MigrationProof::Statement st = {};
    ok = static_cast<bool>(fields >> ki_hex >> owner_hex >> amount_hex >> path) && path <= 2
         && parse_key32(ki_hex, st.legacy_key_image.bytes) && parse_key(owner_hex, owner)
         && parse_key(amount_hex, amount);
    if (!ok)
      break;
    st.pq_output.owner_commitment.bytes.assign(owner.begin(), owner.end());
    st.pq_output.amount_commitment.bytes.assign(amount.begin(), amount.end());
    st.path = static_cast<MigrationPath>(path);
    proved.statements.push_back(st);
  }
  return ok;
}

// "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner_commitment> <amount_commitment>)... <ms>"
bool manager::parse_transfer_line(const std::string& line, proved_transfer& proved)
{
  proved = {};
  if (line.compare(0, 4, "OKT ") != 0)
    return false;
  std::istringstream fields(line.substr(4));
  std::string root_hex, notes_hex, hex;
  std::uint64_t n_in = 0, n_out = 0;
  bool ok = static_cast<bool>(fields >> root_hex >> proved.fee >> notes_hex >> n_in) && n_in <= 1024
         && parse_key(root_hex, proved.pq_root) && parse_key(notes_hex, proved.notes_hash);
  for (std::uint64_t i = 0; ok && i < n_in; ++i)
  {
    pq32 k;
    ok = static_cast<bool>(fields >> hex) && parse_key(hex, k);
    proved.key_images.push_back(k);
  }
  ok = ok && static_cast<bool>(fields >> n_out) && n_out <= 1024;
  for (std::uint64_t i = 0; ok && i < n_out; ++i)
  {
    pq32 owner, amount;
    std::string owner_hex;
    ok = static_cast<bool>(fields >> owner_hex >> hex) && parse_key(owner_hex, owner) && parse_key(hex, amount);
    proved.outputs.emplace_back(owner, amount);
  }
  return ok;
}

bool manager::run_verifier(const std::vector<std::uint8_t>& proof, node32& root,
                           std::vector<MigrationProof::Statement>& statements, bool& batch, pq32& notes,
                           std::uint64_t& ms, std::string& error)
{
  std::vector<std::string> lines;
  bool aggregate = false;
  if (!run_verifier_lines(proof, lines, aggregate, ms, error))
    return false;
  if (aggregate)
  {
    error = "this is an aggregate proof: use pq_submit_aggregate";
    return false;
  }
  if (lines[0].compare(0, 4, "OKT ") == 0)
  {
    error = "this is not a migration proof";
    return false;
  }
  proved_migration proved;
  if (!parse_migration_line(lines[0], proved))
  {
    error = "cannot read the verifier output: " + lines[0].substr(0, 300);
    return false;
  }
  root = proved.root;
  statements = proved.statements;
  batch = proved.batch;
  notes = proved.notes_hash;
  return true;
}

bool manager::verify_proof(const std::vector<std::uint8_t>& proof, const node32& id,
                           std::vector<MigrationProof::Statement>& statements, std::vector<proved_transfer>& transfers)
{
  std::vector<std::string> lines;
  bool aggregate = false;
  std::uint64_t ms = 0;
  std::string error;
  if (!run_verifier_lines(proof, lines, aggregate, ms, error))
  {
    MWARNING("PQ: " << error);
    return false;
  }
  m_last_verify_ms = ms;
  statements.clear();
  transfers.clear();
  bool roots_known = true;
  for (const std::string& line : lines)
  {
    if (line.compare(0, 4, "OKT ") == 0)
    {
      proved_transfer t;
      if (!parse_transfer_line(line, t))
      {
        MWARNING("PQ: cannot read the verifier output: " << line.substr(0, 300));
        return false;
      }
      transfers.push_back(t);
      continue;
    }
    proved_migration m;
    if (!parse_migration_line(line, m))
    {
      MWARNING("PQ: cannot read the verifier output: " << line.substr(0, 300));
      return false;
    }
    if (m_known_roots.count(m.root) == 0)
    {
      MWARNING("PQ migration: the proof is against a legacy root this node does not know");
      roots_known = false;
      continue;
    }
    statements.insert(statements.end(), m.statements.begin(), m.statements.end());
  }
  // a root may become known later: keep the result only when every root is known
  if (roots_known)
  {
    m_verified[id] = statements;
    m_verified_transfers[id] = transfers;
  }
  return true;
}

// MigrationProof::verify on a STARK proof: pq-verify accepted it, for this statement, against a root the node knows
bool manager::zk_hook(const MigrationProof::Statement& statement, const std::vector<std::uint8_t>& proof)
{
  manager* self = g_manager;
  if (!self)
    return false;
  const node32 id = keccak_of(std::string(reinterpret_cast<const char*>(proof.data()), proof.size()));
  std::vector<MigrationProof::Statement> proved;
  auto it = self->m_verified.find(id);
  if (it != self->m_verified.end())
    proved = it->second;
  else
  {
    std::vector<proved_transfer> transfers;
    if (!self->verify_proof(proof, id, proved, transfers))
      return false;
  }
  for (const MigrationProof::Statement& p : proved)
    if (p.legacy_key_image.bytes == statement.legacy_key_image.bytes && p.path == statement.path
        && p.pq_output.owner_commitment.bytes == statement.pq_output.owner_commitment.bytes
        && p.pq_output.amount_commitment.bytes == statement.pq_output.amount_commitment.bytes)
      return true;
  return false;
}

bool manager::run_transfer_verifier(const std::vector<std::uint8_t>& proof, proved_transfer& proved, std::uint64_t& ms,
                                    std::string& error)
{
  std::vector<std::string> lines;
  bool aggregate = false;
  if (!run_verifier_lines(proof, lines, aggregate, ms, error))
    return false;
  if (aggregate)
  {
    error = "this is an aggregate proof: use pq_submit_aggregate";
    return false;
  }
  if (lines[0].compare(0, 4, "OKT ") != 0)
  {
    error = "this is not a transfer proof";
    return false;
  }
  if (!parse_transfer_line(lines[0], proved))
  {
    error = "cannot read the verifier output: " + lines[0].substr(0, 300);
    return false;
  }
  return true;
}

void manager::refresh_pq_tree(const std::vector<PQOwnedOutput>& outputs)
{
  bool rebuild = m_pq_leaves.size() > outputs.size() || m_pq_roots.empty();
  if (!rebuild && !m_pq_leaves.empty())
    rebuild = m_pq_leaves.back() != pq_leaf(outputs[m_pq_leaves.size() - 1]);
  if (rebuild)
  {
    m_pq_leaves.clear();
    m_pq_roots.clear();
    m_pq_roots.emplace(frontier<pq32, true>().root(), 0);
  }
  if (m_pq_leaves.size() == outputs.size())
    return;
  frontier<pq32, true> tree;
  for (const pq32& leaf : m_pq_leaves)
    tree.append(leaf);
  while (m_pq_leaves.size() < outputs.size())
  {
    m_pq_leaves.push_back(pq_leaf(outputs[m_pq_leaves.size()]));
    tree.append(m_pq_leaves.back());
    m_pq_roots.emplace(tree.root(), m_pq_leaves.size());
  }
}

// PQTransferProof::verify: pq-verify accepted the proof, against a root of state's PQ output tree, for exactly this
// transfer's key images, outputs, fee and notes
bool manager::transfer_hook(const PQState& state, const PQTransferTransaction& transfer)
{
  manager* self = g_manager;
  if (!self || transfer.proof.empty())
    return false;
  node32 id;
  if (is_cover_ref(transfer.proof))
    std::memcpy(id.data(), transfer.proof.data() + sizeof(cover_ref_magic), 32);
  else
    id = keccak_of(std::string(reinterpret_cast<const char*>(transfer.proof.data()), transfer.proof.size()));
  std::vector<proved_transfer> candidates;
  auto it = self->m_verified_transfers.find(id);
  if (it != self->m_verified_transfers.end())
    candidates = it->second;
  else if (is_cover_ref(transfer.proof))
    return false; // the block proof that covers it was not checked: never run pq-verify on a reference
  else
  {
    std::vector<MigrationProof::Statement> statements;
    if (!self->verify_proof(transfer.proof, id, statements, candidates))
      return false;
  }
  self->refresh_pq_tree(state.outputs);
  // the proof (alone, or an aggregate) proved this transfer: same root, fee, key images, outputs and notes
  const auto matches = [&](const proved_transfer& proved) {
    const auto root = self->m_pq_roots.find(proved.pq_root);
    if (root == self->m_pq_roots.end() || root->second > state.outputs.size())
      return false;
    if (proved.fee != transfer.fee || proved.key_images.size() != transfer.key_images.size()
        || proved.outputs.size() != transfer.outputs.size())
      return false;
    for (std::size_t i = 0; i < proved.key_images.size(); ++i)
      if (transfer.key_images[i].bytes != std::vector<std::uint8_t>(proved.key_images[i].begin(), proved.key_images[i].end()))
        return false;
    for (std::size_t i = 0; i < proved.outputs.size(); ++i)
    {
      const PQOwnedOutput& o = transfer.outputs[i];
      if (o.owner_commitment.bytes != std::vector<std::uint8_t>(proved.outputs[i].first.begin(), proved.outputs[i].first.end())
          || o.amount_commitment.bytes != std::vector<std::uint8_t>(proved.outputs[i].second.begin(), proved.outputs[i].second.end()))
        return false;
    }
    return notes_hash(transfer.outputs) == proved.notes_hash;
  };
  for (const proved_transfer& proved : candidates)
    if (matches(proved))
      return true;
  return false;
}

bool manager::submit_transfer(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                              transfer_result& result, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (proof.empty())
  {
    error = "empty proof";
    return false;
  }
  proved_transfer proved;
  std::uint64_t ms = 0;
  if (!run_transfer_verifier(proof, proved, ms, error))
    return false;
  submit_verified_transfer(proof, proved, notes, ms, result);
  return true;
}

void manager::submit_verified_transfer(const std::vector<std::uint8_t>& proof, const proved_transfer& proved,
                                       const std::vector<std::vector<std::uint8_t>>& notes, std::uint64_t ms,
                                       transfer_result& result)
{
  result = {};
  result.verify_ms = ms;
  result.fee = proved.fee;
  result.pq_root = to_hex(proved.pq_root);
  for (const pq32& k : proved.key_images)
    result.key_images.push_back(to_hex(k));
  if (notes.size() != proved.outputs.size())
  {
    result.reason = "give one note per output";
    return;
  }
  refresh_pq_tree(m_pq_state.outputs);
  if (m_pq_roots.count(proved.pq_root) == 0)
  {
    result.reason = "the proof is against a PQ root this node does not know";
    return;
  }
  for (const pq32& k : proved.key_images)
    for (const PQKeyImage& used : m_pq_state.used_key_images)
      if (used.bytes == std::vector<std::uint8_t>(k.begin(), k.end()))
      {
        result.reason = "a key image is used already: " + to_hex(k);
        return;
      }

  PQTransaction t = {};
  t.type = PQTransactionType::transfer;
  for (const pq32& k : proved.key_images)
    t.transfer.key_images.push_back({std::vector<std::uint8_t>(k.begin(), k.end())});
  for (std::size_t i = 0; i < proved.outputs.size(); ++i)
  {
    PQOwnedOutput o;
    o.owner_commitment.bytes.assign(proved.outputs[i].first.begin(), proved.outputs[i].first.end());
    o.amount_commitment.bytes.assign(proved.outputs[i].second.begin(), proved.outputs[i].second.end());
    o.note.bytes = notes[i];
    t.transfer.outputs.push_back(o);
  }
  t.transfer.fee = proved.fee;
  t.transfer.proof = proof;
  m_verified_transfers[keccak_of(std::string(reinterpret_cast<const char*>(proof.data()), proof.size()))].push_back(proved);

  const std::uint64_t first = m_pq_state.outputs.size();
  if (!apply_pq({t}, true))
  {
    result.reason = "refused by the PQ state: the notes do not match the proof";
    return;
  }
  result.accepted = true;
  for (std::uint64_t i = 0; i < proved.outputs.size(); ++i)
    result.output_indices.push_back(first + i);
}

bool manager::get_outputs(std::uint64_t start, std::uint64_t count, std::vector<pq_output_entry>& outputs,
                          std::uint64_t& total, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  std::vector<const char*> origin;
  std::vector<const PQTransferTransaction*> from;
  for (const std::vector<PQTransaction>& merge : m_pq_state.applied_transactions)
    for (const PQTransaction& t : merge)
    {
      if (t.type == PQTransactionType::legacy_mint)
      {
        origin.push_back("legacy_mint");
        from.push_back(nullptr);
      }
      else
      {
        origin.insert(origin.end(), t.transfer.outputs.size(), "transfer");
        from.insert(from.end(), t.transfer.outputs.size(), &t.transfer);
      }
    }
  total = m_pq_state.outputs.size();
  const std::uint64_t end = std::min<std::uint64_t>(total, start + std::min<std::uint64_t>(count, 1000));
  for (std::uint64_t i = start; i < end; ++i)
  {
    const PQOwnedOutput& o = m_pq_state.outputs[i];
    std::string kis;
    if (i < from.size() && from[i])
      for (const PQKeyImage& ki : from[i]->key_images)
        kis += to_hex(ki.bytes);
    outputs.push_back({i, to_hex(o.owner_commitment.bytes), to_hex(o.amount_commitment.bytes), to_hex(o.note.bytes),
                       i < origin.size() ? origin[i] : "unknown", kis});
  }
  return true;
}

bool manager::key_images_spent(const std::vector<std::string>& key_images, std::vector<bool>& spent, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  std::set<std::vector<std::uint8_t>> used;
  for (const PQKeyImage& k : m_pq_state.used_key_images)
    used.insert(k.bytes);
  for (const std::string& hex : key_images)
  {
    pq32 k;
    if (!parse_key(hex, k))
    {
      error = "bad key image: " + hex;
      return false;
    }
    spent.push_back(used.count(std::vector<std::uint8_t>(k.begin(), k.end())) != 0);
  }
  return true;
}

bool manager::rollback(bool by_pq_merge, std::uint64_t merge_id, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (!apply_rollback(by_pq_merge, merge_id, true))
  {
    error = "no such merge (migration merges: " + std::to_string(m_migration_state.applied_migration_transactions.size())
          + ", PQ merges: " + std::to_string(m_pq_state.applied_transactions.size()) + ")";
    return false;
  }
  return true;
}

void manager::write_log_record(std::uint8_t kind, const std::string& payload)
{
  std::ofstream f(m_log_path, std::ios::binary | std::ios::app);
  if (f.tellp() == 0)
    f.write(log_magic, sizeof(log_magic));
  f.put(static_cast<char>(kind));
  f.write(payload.data(), payload.size());
  if (!f)
    MERROR("PQ migration: failed to write " << m_log_path);
}

void manager::refresh_frozen()
{
  std::vector<crypto::key_image> all;
  for (const std::vector<MigrationTransaction>& merge : m_migration_state.applied_migration_transactions)
    for (const MigrationTransaction& t : merge)
      if (t.type == MigrationTransactionType::legacy_output)
        all.push_back(from32<crypto::key_image>(t.legacy_output.legacy_key_image.bytes));
  if (!pq_frozen::replace(all))
    MERROR("PQ migration: failed to write the frozen key images");
}

bool manager::apply_pq(const std::vector<PQTransaction>& transactions, bool write_log)
{
  if (!apply_pq_transactions(m_pq_state, transactions))
  {
    refresh_pq_tree(m_pq_state.outputs);
    return false;
  }
  refresh_pq_tree(m_pq_state.outputs);
  m_pq_transfers = count_transfers(m_pq_state);
  if (write_log)
  {
    std::string out;
    put_u64(out, transactions.size());
    for (const PQTransaction& t : transactions)
      put_pq_transaction(out, t);
    write_log_record(record_pq, out);
  }
  return true;
}

bool manager::apply_rollback(bool by_pq_merge, std::uint64_t merge_id, bool write_log)
{
  MigrationState migration_state = m_migration_state;
  PQState pq_state = m_pq_state;
  const bool ok = by_pq_merge
    ? rollback_pq_transactions(pq_state, merge_id) && sync_migration_state(migration_state, pq_state)
    : rollback_migration_transactions(migration_state, pq_state, merge_id);
  if (!ok)
    return false;
  m_migration_state = std::move(migration_state);
  m_pq_state = std::move(pq_state);
  refresh_frozen();
  refresh_pq_tree(m_pq_state.outputs);
  m_zk_migrations = count_zk_migrations(m_migration_state);
  m_pq_transfers = count_transfers(m_pq_state);
  if (write_log)
  {
    std::string out;
    put_u8(out, by_pq_merge ? 1 : 0);
    put_u64(out, merge_id);
    write_log_record(record_rollback, out);
  }
  return true;
}

bool manager::keys_closed(MigrationPath path, std::string& reason) const
{
  if (path == MigrationPath::seed || !pq_frozen::keys_closed(m_legacy_height))
    return false;
  reason = "migrations without the seed closed at height " + std::to_string(pq_frozen::close_height());
  return true;
}

bool manager::spend_in_pool(const LegacyKeyImage& key_image) const
{
  // once old-style spends are closed, one left in the pool can never get into a block
  if (pq_frozen::keys_closed(m_legacy_height))
    return false;
  std::vector<bool> in_pool;
  return m_core.are_key_images_spent_in_pool({from32<crypto::key_image>(key_image.bytes)}, in_pool)
      && !in_pool.empty() && in_pool[0];
}

std::string manager::refusal(const MigrationLegacyOutputTransaction& t, MigrationStatusType before) const
{
  if (before == MigrationStatusType::waiting && t.path != MigrationPath::seed)
    return "already waiting; only the seed path can replace it";
  if (!fits_supply(m_legacy_state, m_migration_state, t.path, t.amount))
    return "over the supply: more coins would come through than were ever made";
  return "refused by the migration state";
}

bool manager::submit(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                     const std::vector<shown_amount>& amounts, std::vector<migrate_item>& items, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (proof.empty())
  {
    error = "empty proof";
    return false;
  }

  node32 root;
  pq32 proved_notes;
  std::vector<MigrationProof::Statement> statements;
  bool batch = false;
  std::uint64_t ms = 0;
  if (!run_verifier(proof, root, statements, batch, proved_notes, ms, error))
    return false;
  return submit_verified(proof, proved_migration{root, statements, batch, proved_notes}, notes, amounts, ms, items, error);
}

bool manager::submit_verified(const std::vector<std::uint8_t>& proof, const proved_migration& proved,
                              const std::vector<std::vector<std::uint8_t>>& notes,
                              const std::vector<shown_amount>& amounts, std::uint64_t ms,
                              std::vector<migrate_item>& items, std::string& error)
{
  const node32& root = proved.root;
  const std::vector<MigrationProof::Statement>& statements = proved.statements;
  const pq32& proved_notes = proved.notes_hash;
  if (proved.batch)
  {
    // the proof commits to its notes: a relay cannot swap them
    std::vector<PQOwnedOutput> with_notes(notes.size());
    for (std::size_t i = 0; i < notes.size(); ++i)
      with_notes[i].note.bytes = notes[i];
    if (notes.size() != statements.size())
    {
      error = "give one note per migration of the batch";
      return false;
    }
    if (notes_hash(with_notes) != proved_notes)
    {
      error = "the notes do not match the proof";
      return false;
    }
  }
  else if (notes.size() > 1)
  {
    error = "a single migration proof takes one note";
    return false;
  }
  if (amounts.size() != statements.size())
  {
    error = "give the amount of every migration of the proof, in order";
    return false;
  }

  const node32 id = keccak_of(std::string(reinterpret_cast<const char*>(proof.data()), proof.size()));
  // appended: an aggregate proof holds the statements of every migration proof inside it
  std::vector<MigrationProof::Statement>& known = m_verified[id];
  known.insert(known.end(), statements.begin(), statements.end());
  items.assign(statements.size(), migrate_item{});
  for (std::size_t i = 0; i < statements.size(); ++i)
  {
    const MigrationProof::Statement& statement = statements[i];
    migrate_item& item = items[i];
    item.verify_ms = ms;
    item.key_image = to_hex(statement.legacy_key_image.bytes);
    item.legacy_root = to_hex(root);
    item.pq_owner_commitment = to_hex(statement.pq_output.owner_commitment.bytes);
    item.pq_amount_commitment = to_hex(statement.pq_output.amount_commitment.bytes);
    if (m_known_roots.count(root) == 0)
    {
      item.reason = "the proof is against a legacy root this node does not know";
      continue;
    }
    MigrationTransaction t = {};
    t.type = MigrationTransactionType::legacy_output;
    t.legacy_output.legacy_key_image = statement.legacy_key_image;
    t.legacy_output.pq_output = statement.pq_output;
    t.legacy_output.path = statement.path;
    t.legacy_output.amount = amounts[i].amount;
    t.legacy_output.amount_randomness.bytes.assign(amounts[i].randomness.begin(), amounts[i].randomness.end());
    if (!shown_amount_matches(t.legacy_output))
    {
      item.reason = "the amount shown is not the one in the proof";
      continue;
    }
    item.amount = t.legacy_output.amount;
    if (keys_closed(statement.path, item.reason))
      continue;
    const MigrationStatus before = migration_status(m_legacy_state, m_migration_state, statement.legacy_key_image);
    if (before.type == MigrationStatusType::spent)
    {
      item.reason = "the legacy output is spent";
      continue;
    }
    if (before.type == MigrationStatusType::migrated)
    {
      item.reason = "already migrated";
      continue;
    }
    if (spend_in_pool(statement.legacy_key_image))
    {
      item.reason = "a legacy spend of this output is in the pool";
      continue;
    }
    if (i < notes.size())
      t.legacy_output.pq_output.note.bytes = notes[i];
    t.legacy_output.proof.zk_proof = proof;
    if (apply({t}, true))
      item.accepted = true;
    else
      item.reason = refusal(t.legacy_output, before.type);
  }
  return true;
}

bool manager::submit_aggregate(const std::vector<std::uint8_t>& proof,
                               const std::vector<std::vector<std::vector<std::uint8_t>>>& notes,
                               const std::vector<std::vector<shown_amount>>& amounts,
                               std::vector<aggregate_item>& items, std::uint64_t& verify_ms, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (proof.empty())
  {
    error = "empty proof";
    return false;
  }
  std::vector<std::string> lines;
  bool aggregate = false;
  if (!run_verifier_lines(proof, lines, aggregate, verify_ms, error))
    return false;
  if (!aggregate)
  {
    error = "not an aggregate proof: use pq_submit_migration or pq_submit_transfer";
    return false;
  }
  if (notes.size() != lines.size() || amounts.size() != lines.size())
  {
    error = "give the notes of every proof in the aggregate, in order";
    return false;
  }
  // read every line first, so a bad one changes nothing
  std::vector<proved_migration> migrations(lines.size());
  std::vector<proved_transfer> transfers(lines.size());
  for (std::size_t i = 0; i < lines.size(); ++i)
    if (!(lines[i].compare(0, 4, "OKT ") == 0 ? parse_transfer_line(lines[i], transfers[i])
                                               : parse_migration_line(lines[i], migrations[i])))
    {
      error = "cannot read the verifier output: " + lines[i].substr(0, 300);
      return false;
    }
  items.assign(lines.size(), aggregate_item{});
  for (std::size_t i = 0; i < lines.size(); ++i)
  {
    aggregate_item& item = items[i];
    item.is_transfer = lines[i].compare(0, 4, "OKT ") == 0;
    if (item.is_transfer)
    {
      submit_verified_transfer(proof, transfers[i], notes[i], verify_ms, item.transfer);
      continue;
    }
    std::string why;
    if (!submit_verified(proof, migrations[i], notes[i], amounts[i], verify_ms, item.migrations, why))
    {
      migrate_item refused = {};
      refused.reason = why;
      item.migrations.assign(1, refused);
    }
  }
  return true;
}

bool manager::submit_cover(const std::vector<std::uint8_t>& proof, cover_result& result, std::string& error)
{
  std::lock_guard<std::mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  result = {};
  if (proof.empty())
  {
    error = "empty proof";
    return false;
  }
  const node32 id = keccak_of(std::string(reinterpret_cast<const char*>(proof.data()), proof.size()));
  if (m_covers.count(id) != 0)
  {
    error = "this block proof covers its transfers already";
    return false;
  }
  std::vector<std::string> lines;
  bool aggregate = false;
  if (!run_verifier_lines(proof, lines, aggregate, result.verify_ms, error))
    return false;
  if (!aggregate)
  {
    error = "not a block proof: a cover takes a proof made by pq-block-aggregate";
    return false;
  }
  std::vector<proved_transfer> proved(lines.size());
  for (std::size_t i = 0; i < lines.size(); ++i)
    if (lines[i].compare(0, 4, "OKT ") != 0 || !parse_transfer_line(lines[i], proved[i]))
    {
      error = "a cover takes transfers only: " + lines[i].substr(0, 300);
      return false;
    }

  // find each proved transfer in the state: the same key images, outputs, fee and notes, against a root the tree
  // had before the transfer's own outputs were added
  refresh_pq_tree(m_pq_state.outputs);
  const auto same = [&](const proved_transfer& p, const PQTransferTransaction& t, std::uint64_t first) {
    const auto root = m_pq_roots.find(p.pq_root);
    if (root == m_pq_roots.end() || root->second > first)
      return false;
    if (p.fee != t.fee || p.key_images.size() != t.key_images.size() || p.outputs.size() != t.outputs.size())
      return false;
    for (std::size_t i = 0; i < p.key_images.size(); ++i)
      if (t.key_images[i].bytes != std::vector<std::uint8_t>(p.key_images[i].begin(), p.key_images[i].end()))
        return false;
    for (std::size_t i = 0; i < p.outputs.size(); ++i)
      if (t.outputs[i].owner_commitment.bytes != std::vector<std::uint8_t>(p.outputs[i].first.begin(), p.outputs[i].first.end())
          || t.outputs[i].amount_commitment.bytes != std::vector<std::uint8_t>(p.outputs[i].second.begin(), p.outputs[i].second.end()))
        return false;
    return notes_hash(t.outputs) == p.notes_hash;
  };
  const std::size_t none = static_cast<std::size_t>(-1);
  std::vector<std::pair<std::size_t, std::size_t>> where(proved.size(), {none, none});
  std::uint64_t first = 0;
  for (std::size_t m = 0; m < m_pq_state.applied_transactions.size(); ++m)
    for (std::size_t k = 0; k < m_pq_state.applied_transactions[m].size(); ++k)
    {
      const PQTransaction& t = m_pq_state.applied_transactions[m][k];
      if (t.type != PQTransactionType::transfer)
      {
        ++first; // a legacy mint adds one output
        continue;
      }
      for (std::size_t i = 0; i < proved.size(); ++i)
        if (where[i].first == none && same(proved[i], t.transfer, first))
        {
          where[i] = {m, k};
          break;
        }
      first += t.transfer.outputs.size();
    }
  std::set<std::pair<std::size_t, std::size_t>> seen;
  for (std::size_t i = 0; i < proved.size(); ++i)
  {
    if (where[i].first == none)
    {
      error = "transfer " + std::to_string(i) + " of the block proof is not in the PQ state, or differs from it";
      return false;
    }
    if (!seen.insert(where[i]).second)
    {
      error = "the block proof states one transfer twice";
      return false;
    }
    if (is_cover_ref(m_pq_state.applied_transactions[where[i].first][where[i].second].transfer.proof))
    {
      error = "transfer " + std::to_string(i) + " of the block proof is covered already";
      return false;
    }
  }

  std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>> refs;
  const std::vector<std::uint8_t> ref = make_cover_ref(id);
  for (const auto& w : where)
    refs[m_pq_state.applied_transactions[w.first][w.second].transfer.key_images.front().bytes] = ref;
  {
    std::ifstream f(m_log_path, std::ios::binary | std::ios::ate);
    result.log_bytes_before = f ? static_cast<std::uint64_t>(f.tellg()) : 0;
  }
  m_covers[id] = proof;
  if (!rewrite_log(refs, error))
  {
    m_covers.erase(id);
    return false;
  }
  m_verified_transfers[id] = proved;
  for (const auto& w : where)
    m_pq_state.applied_transactions[w.first][w.second].transfer.proof = ref;
  result.covered = proved.size();
  {
    std::ifstream f(m_log_path, std::ios::binary | std::ios::ate);
    result.log_bytes_after = f ? static_cast<std::uint64_t>(f.tellg()) : 0;
  }
  MGINFO("PQ: a block proof covers " << result.covered << " transfers; the log went from " << result.log_bytes_before
         << " to " << result.log_bytes_after << " bytes");
  return true;
}

bool manager::rewrite_log(const std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>>& refs, std::string& error)
{
  std::string data;
  {
    std::ifstream f(m_log_path, std::ios::binary);
    if (f)
      data.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  }
  if (!data.empty() && (data.size() < sizeof(log_magic) || std::memcmp(data.data(), log_magic, sizeof(log_magic)) != 0))
  {
    error = m_log_path + " is not a PQ migration log";
    return false;
  }
  std::string out(log_magic, sizeof(log_magic));
  // block proofs first, so they are checked before the transfers that refer to them
  for (const auto& cover : m_covers)
  {
    put_u8(out, record_cover);
    put_bytes(out, cover.second);
  }
  reader r{data, data.empty() ? 0 : sizeof(log_magic), false};
  while (r.pos < data.size())
  {
    const std::uint8_t kind = r.u8();
    if (kind == record_cover)
    {
      std::vector<std::uint8_t> written_above;
      r.bytes(written_above);
      continue;
    }
    if (kind == record_rollback)
    {
      const std::uint8_t by_pq = r.u8();
      const std::uint64_t merge_id = r.u64();
      put_u8(out, kind);
      put_u8(out, by_pq);
      put_u64(out, merge_id);
      continue;
    }
    if (kind != record_migration && kind != record_pq)
    {
      r.failed = true;
      break;
    }
    const std::uint64_t count = r.u64();
    if (r.failed || count > data.size())
    {
      r.failed = true;
      break;
    }
    put_u8(out, kind);
    put_u64(out, count);
    for (std::uint64_t i = 0; i < count && !r.failed; ++i)
    {
      if (kind == record_migration)
      {
        MigrationTransaction t;
        get_transaction(r, t);
        put_transaction(out, t);
        continue;
      }
      PQTransaction t;
      get_pq_transaction(r, t);
      if (t.type == PQTransactionType::transfer && !t.transfer.key_images.empty())
      {
        const auto ref = refs.find(t.transfer.key_images.front().bytes);
        if (ref != refs.end())
          t.transfer.proof = ref->second;
      }
      put_pq_transaction(out, t);
    }
  }
  if (r.failed)
  {
    error = m_log_path + " is cut short or damaged";
    return false;
  }
  const std::string next = m_log_path + ".new";
  {
    std::ofstream f(next, std::ios::binary | std::ios::trunc);
    f.write(out.data(), out.size());
    f.flush();
    if (!f)
    {
      error = "cannot write " + next;
      return false;
    }
  }
  if (std::rename(next.c_str(), m_log_path.c_str()) != 0)
  {
    error = "cannot rename " + next + " over " + m_log_path;
    return false;
  }
  return true;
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
  refresh_pq_tree(m_pq_state.outputs);
  m_zk_migrations = count_zk_migrations(m_migration_state);

  if (write_log)
  {
    std::string out;
    put_u64(out, transactions.size());
    for (const MigrationTransaction& t : transactions)
      put_transaction(out, t);
    write_log_record(record_migration, out);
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
    const std::uint8_t kind = r.u8();
    bool applied = false;
    if (kind == record_migration || kind == record_pq)
    {
      const std::uint64_t count = r.u64();
      if (r.failed || count > data.size())
      {
        r.failed = true;
        break;
      }
      if (kind == record_migration)
      {
        std::vector<MigrationTransaction> transactions(count);
        for (MigrationTransaction& t : transactions)
          get_transaction(r, t);
        if (r.failed)
          break;
        applied = apply(transactions, false);
      }
      else
      {
        std::vector<PQTransaction> transactions(count);
        for (PQTransaction& t : transactions)
          get_pq_transaction(r, t);
        if (r.failed)
          break;
        applied = apply_pq(transactions, false);
      }
    }
    else if (kind == record_cover)
    {
      std::vector<std::uint8_t> proof;
      r.bytes(proof);
      if (r.failed)
        break;
      const node32 id = keccak_of(std::string(reinterpret_cast<const char*>(proof.data()), proof.size()));
      std::vector<MigrationProof::Statement> statements;
      std::vector<proved_transfer> transfers;
      applied = verify_proof(proof, id, statements, transfers) && statements.empty() && !transfers.empty();
      if (applied)
        m_covers[id] = std::move(proof);
    }
    else if (kind == record_rollback)
    {
      const bool by_pq = r.u8() != 0;
      const std::uint64_t id = r.u64();
      if (r.failed)
        break;
      applied = apply_rollback(by_pq, id, false);
    }
    else
    {
      r.failed = true;
      break;
    }
    if (!applied)
      MWARNING("PQ migration: record " << merges << " of the log is refused now, skipped");
    ++merges;
  }
  if (r.failed)
  {
    error = m_log_path + " is cut short or damaged";
    return false;
  }
  MGINFO("PQ migration: replayed " << merges << " records from " << m_log_path);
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
  static const bool blake2s_ok = pq_blake2s::self_test();
  if (!blake2s_ok)
  {
    error = "BLAKE2s self-test failed: this build cannot hash the PQ output tree";
    return false;
  }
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
  if (m_require_zk && !request.build_only)
  {
    error = "this node takes only STARK proofs (--pq-require-zk): use pq_build_witness, pq-prove, pq_submit_migration";
    return false;
  }

  // the keys, and for the seed path what the seed gives
  crypto::secret_key spend, view;
  std::vector<std::uint8_t> seed_derived;
  KeyDerivationScheme scheme = KeyDerivationScheme::wallet2_electrum_hashed;
  if (request.path == MigrationPath::seed && !request.seed_derived.empty())
  {
    // any scheme of equation 8: the wallet gives seed_derived_bytes and the keys; the relation checks they match
    std::string bin;
    if (!scheme_from_name(request.scheme, scheme))
    {
      error = "scheme must be one of ledger, mymonero, trezor, polyseed, wallet2_electrum_hashed, cake";
      return false;
    }
    if (!epee::string_tools::parse_hexstr_to_binbuff(request.seed_derived, bin) || bin.empty() || bin.size() > 256)
    {
      error = "seed_derived must be hex";
      return false;
    }
    seed_derived.assign(bin.begin(), bin.end());
    std::array<std::uint8_t, 32> s, v;
    if (!parse_key32(request.spend_secret_key, s) || !parse_key32(request.view_secret_key, v))
    {
      error = "with seed_derived, give spend_secret_key and view_secret_key too";
      return false;
    }
    spend = from32<crypto::secret_key>(s);
    view = from32<crypto::secret_key>(v);
  }
  else if (request.path == MigrationPath::seed)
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
    if (!epee::string_tools::parse_hexstr_to_binbuff(request.pq_owner_commitment, bin) || bin.size() != 32)
    {
      error = "pq_owner_commitment must be 96 hex characters";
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

    if (keys_closed(request.path, item.reason))
    {
      items.push_back(item);
      continue;
    }

    if (spend_in_pool(I))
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
    m.amount = w.amount;
    m.amount_randomness = w.pq_amount_randomness;
    w.amount_mask.bytes = pod32(o.mask);
    w.amount_mask_valid = o.mask_valid;

    // equation 11: the BLAKE2s amount commitment of pq_hf16_monero.cpp
    {
      const auto c = pq_blake2s::amount_commitment_bytes(o.amount, w.pq_amount_randomness.bytes.data());
      m.pq_output.amount_commitment.bytes.assign(c.begin(), c.end());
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
      w.key_derivation_scheme = scheme;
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
    if (request.build_only)
    {
      item.witness_json = witness_json(statement, w, m_legacy_state.outputs[o.j], merkle_path(o.j), m_root);
      item.legacy_root = to_hex(m_root);
      item.accepted = true;
      items.push_back(item);
      continue;
    }
    if (apply({t}, true))
      item.accepted = true;
    else
      item.reason = refusal(t.legacy_output, before.type);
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
    item.amount = s.amount;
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
  result.supply = m_legacy_state.supply.str();
  result.migrated_amount = migrated_total(m_migration_state).str();
  result.waiting_amount = waiting_total(m_migration_state).str();
  result.keys_close_height = pq_frozen::close_height();
  result.keys_closed = pq_frozen::keys_closed(m_legacy_height);
  result.legacy_root = to_hex(m_root);
  result.zk_migrations = m_zk_migrations;
  result.pq_merges = m_pq_state.applied_transactions.size();
  result.pq_used_key_images = m_pq_state.used_key_images.size();
  result.pq_transfers = m_pq_transfers;
  result.pq_covered = 0;
  for (const std::vector<PQTransaction>& merge : m_pq_state.applied_transactions)
    for (const PQTransaction& t : merge)
      if (t.type == PQTransactionType::transfer && is_cover_ref(t.transfer.proof))
        ++result.pq_covered;
  {
    std::ifstream f(m_log_path, std::ios::binary | std::ios::ate);
    result.log_bytes = f ? static_cast<std::uint64_t>(f.tellg()) : 0;
  }
  refresh_pq_tree(m_pq_state.outputs);
  frontier<pq32, true> tree;
  for (const pq32& leaf : m_pq_leaves)
    tree.append(leaf);
  result.pq_root = to_hex(tree.root());
  return true;
}
}
