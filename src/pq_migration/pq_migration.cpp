#include "pq_migration.h"
#include "blake2s.h"

#include <algorithm>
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
#include "cryptonote_protocol/cryptonote_protocol_handler_common.h"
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
  // bytes, for items on disk and between nodes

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

  node32 keccak_of(const void* data, std::size_t size)
  {
    crypto::hash h;
    crypto::cn_fast_hash(data, size, h);
    return pod32(h);
  }

  node32 keccak_of(const std::string& data) { return keccak_of(data.data(), data.size()); }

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
  // a message between nodes takes at most 50 MB (P2P_DEFAULT_PACKET_MAX_SIZE)
  const std::uint64_t max_item_bytes = 45000000;
  const std::uint64_t max_body_bytes = 16000000;
  const std::size_t max_block_items = 1024;
  // the pool: how much it holds, and how long an item may wait in it
  const std::uint64_t max_pool_bytes = 1000000000;
  const std::uint64_t max_pool_wait = 3 * 24 * 60 * 60 * std::uint64_t(1000000);

  const node32 no_cover = {};

  const char unknown_legacy_root[] = "the proof is against a legacy root this node does not know";
  const char unknown_pq_root[] = "the proof is against a PQ root this node does not know";

  std::uint64_t now_us()
  {
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  }

  std::string to_hex(const crypto::hash& h) { return epee::string_tools::pod_to_hex(h); }

  // a leaf of the PQ output tree: H(LEAF; owner commitment, amount commitment), BLAKE2s
  pq32 pq_leaf(const PQOwnedOutput& o)
  {
    if (o.owner_commitment.bytes.size() != 32 || o.amount_commitment.bytes.size() != 32)
      return pq32{};
    return pq_blake2s::leaf_bytes(o.owner_commitment.bytes.data(), o.amount_commitment.bytes.data());
  }

  // what a proof commits to for its notes: Keccak256("pq_notes" || for each output: len LE8 || note)
  pq32 notes_hash(const std::vector<std::vector<std::uint8_t>>& notes)
  {
    std::string b = "pq_notes";
    for (const std::vector<std::uint8_t>& note : notes)
      put_bytes(b, note);
    return keccak_of(b);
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

  // the lines of pq-verify (pq-zk/script/src/bin/verify.rs), read, and written again without the time at the end

  // "OK <root> <key_image> <owner> <amount> <path>", "OKB <root> <notes_hash> <n> (<key_image> <owner> <amount> <path>)..."
  bool parse_migration_line(const std::string& line, proved_migration& proved)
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

  std::string migration_line(const proved_migration& proved)
  {
    std::string line = (proved.batch ? "OKB " : "OK ") + to_hex(proved.root);
    if (proved.batch)
      line += " " + to_hex(proved.notes_hash) + " " + std::to_string(proved.statements.size());
    for (const MigrationProof::Statement& st : proved.statements)
      line += " " + to_hex(st.legacy_key_image.bytes) + " " + to_hex(st.pq_output.owner_commitment.bytes) + " "
            + to_hex(st.pq_output.amount_commitment.bytes) + " " + std::to_string(static_cast<unsigned>(st.path));
    return line;
  }

  // "OKT <pq_root> <fee> <notes_hash> <n_in> <key_image>... <n_out> (<owner> <amount>)..."
  bool parse_transfer_line(const std::string& line, proved_transfer& proved)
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

  std::string transfer_line(const proved_transfer& proved)
  {
    std::string line = "OKT " + to_hex(proved.pq_root) + " " + std::to_string(proved.fee) + " " + to_hex(proved.notes_hash)
                     + " " + std::to_string(proved.key_images.size());
    for (const pq32& k : proved.key_images)
      line += " " + to_hex(k);
    line += " " + std::to_string(proved.outputs.size());
    for (const auto& o : proved.outputs)
      line += " " + to_hex(o.first) + " " + to_hex(o.second);
    return line;
  }

  bool read_line(const std::string& line, section& s)
  {
    s.is_transfer = line.compare(0, 4, "OKT ") == 0;
    if (s.is_transfer ? !parse_transfer_line(line, s.transfer) : !parse_migration_line(line, s.migration))
      return false;
    s.line = s.is_transfer ? transfer_line(s.transfer) : migration_line(s.migration);
    return true;
  }

  // what is wrong with what comes along with a statement, whatever the chain; empty if nothing is
  std::string section_error(const section& s)
  {
    if (s.is_transfer)
    {
      if (s.notes.size() != s.transfer.outputs.size())
        return "give one note per output";
      if (!s.amounts.empty())
        return "a transfer shows no amounts";
      return notes_hash(s.notes) == s.transfer.notes_hash ? "" : "the notes do not match the proof";
    }
    if (s.amounts.size() != s.migration.statements.size())
      return "give the amount of every migration of the proof, in order";
    if (!s.migration.batch)
      return s.notes.empty() ? "" : "this proof does not cover a note, so another node could change it: prove a batch";
    if (s.notes.size() != s.migration.statements.size())
      return "give one note per migration of the batch";
    return notes_hash(s.notes) == s.migration.notes_hash ? "" : "the notes do not match the proof";
  }

  // An item, as nodes send it: the length of its body, the body, the proof. The body is what the proof states, with
  // the notes and amounts. The ID commits to the body and to the hash of the proof, so it can still be checked once a
  // block proof has taken the proof's place.

  const char body_magic[8] = {'P', 'Q', 'I', 'T', 'E', 'M', '0', '1'};
  const char file_magic[8] = {'P', 'Q', 'S', 'T', 'O', 'R', 'E', '1'};

  std::string item_body(const item& it)
  {
    std::string b(body_magic, sizeof(body_magic));
    put_u8(b, it.clear ? 1 : 0);
    if (it.clear)
    {
      put_transaction(b, it.clear_migration);
      return b;
    }
    put_u8(b, it.aggregate ? 1 : 0);
    put_u64(b, it.sections.size());
    for (const section& s : it.sections)
    {
      put_u64(b, s.line.size());
      b += s.line;
      put_u64(b, s.notes.size());
      for (const std::vector<std::uint8_t>& note : s.notes)
        put_bytes(b, note);
      put_u64(b, s.amounts.size());
      for (const shown_amount& a : s.amounts)
      {
        put_u64(b, a.amount);
        put_array(b, a.randomness);
      }
    }
    return b;
  }

  bool read_body(const std::string& body, item& it)
  {
    if (body.size() < sizeof(body_magic) || std::memcmp(body.data(), body_magic, sizeof(body_magic)) != 0)
      return false;
    reader r{body, sizeof(body_magic), false};
    it.clear = r.u8() != 0;
    it.aggregate = false;
    it.sections.clear();
    it.clear_migration = {};
    if (it.clear)
      get_transaction(r, it.clear_migration);
    else
    {
      it.aggregate = r.u8() != 0;
      const std::uint64_t sections = r.u64();
      if (r.failed || sections == 0 || (sections != 1 && !it.aggregate))
        return false;
      for (std::uint64_t i = 0; i < sections; ++i)
      {
        section s = {};
        std::vector<std::uint8_t> line;
        r.bytes(line);
        if (r.failed || !read_line(std::string(line.begin(), line.end()), s))
          return false;
        const std::uint64_t notes = r.u64();
        for (std::uint64_t k = 0; k < notes && !r.failed; ++k)
        {
          s.notes.emplace_back();
          r.bytes(s.notes.back());
        }
        const std::uint64_t amounts = r.u64();
        for (std::uint64_t k = 0; k < amounts && !r.failed; ++k)
        {
          shown_amount a = {};
          a.amount = r.u64();
          r.array(a.randomness);
          s.amounts.push_back(a);
        }
        if (r.failed)
          return false;
        it.sections.push_back(std::move(s));
      }
    }
    // one way to write an item, so nobody can give it a second ID
    return !r.failed && item_body(it) == body;
  }

  // with the proof's size, so that all nodes count the same bytes for a block, also those that never see the proof
  crypto::hash item_id(const std::string& body, const node32& proof_hash, std::uint64_t proof_bytes)
  {
    std::string b = "pq_item";
    put_array(b, keccak_of(body));
    put_array(b, proof_hash);
    put_u64(b, proof_bytes);
    return from32<crypto::hash>(keccak_of(b));
  }

  // splits a message into its body and where the proof starts
  bool split_blob(const std::string& blob, std::string& body, std::size_t& proof_at)
  {
    if (blob.size() > max_item_bytes)
      return false;
    reader r{blob, 0, false};
    const std::uint64_t n = r.u64();
    if (r.failed || n > max_body_bytes || blob.size() - 8 <= n)
      return false;
    body = blob.substr(8, n);
    proof_at = 8 + n;
    return true;
  }

  typedef std::vector<std::pair<crypto::hash, item>> bundled;

  // in place of the size of an item's body
  const std::uint64_t bundle_mark = ~std::uint64_t(0);

  // the mark, the number of transfers, for each in the block proof's order: hash and size of its own proof, and its
  // body; then the block proof
  std::string write_bundle(const bundled& items, const std::vector<std::uint8_t>& proof)
  {
    std::string blob;
    put_u64(blob, bundle_mark);
    put_u64(blob, items.size());
    for (const auto& i : items)
    {
      const std::string body = item_body(i.second);
      put_array(blob, i.second.proof_hash);
      put_u64(blob, i.second.bytes - 8 - body.size());
      put_u64(blob, body.size());
      blob += body;
    }
    blob.append(proof.begin(), proof.end());
    return blob;
  }

  bool is_bundle(const std::string& blob)
  {
    reader r{blob, 0, false};
    return r.u64() == bundle_mark && !r.failed;
  }

  bool read_bundle(const std::string& blob, bundled& items, std::size_t& proof_at)
  {
    items.clear();
    if (blob.size() > max_item_bytes || !is_bundle(blob))
      return false;
    reader r{blob, 8, false};
    const std::uint64_t n = r.u64();
    if (r.failed || n == 0 || n > max_block_items)
      return false;
    std::unordered_set<crypto::hash> seen;
    for (std::uint64_t i = 0; i < n; ++i)
    {
      item it = {};
      node32 proof_hash = {};
      std::vector<std::uint8_t> b;
      r.array(proof_hash);
      const std::uint64_t proof_bytes = r.u64();
      r.bytes(b);
      const std::string body(b.begin(), b.end());
      if (r.failed || proof_bytes == 0 || proof_bytes > max_item_bytes || body.size() > max_body_bytes || !read_body(body, it)
          || it.clear || it.aggregate || !it.sections[0].is_transfer || !section_error(it.sections[0]).empty())
        return false;
      it.proof_hash = proof_hash;
      it.bytes = 8 + body.size() + proof_bytes;
      const crypto::hash id = item_id(body, proof_hash, proof_bytes);
      if (!seen.insert(id).second)
        return false;
      items.emplace_back(id, std::move(it));
    }
    proof_at = r.pos;
    return proof_at < blob.size();
  }

  // the legacy key image of every migration in an item, with what it shows
  template <class F>
  void each_migration(const item& it, const F& f)
  {
    if (it.clear)
    {
      const MigrationLegacyOutputTransaction& m = it.clear_migration.legacy_output;
      f(m.legacy_key_image, m.pq_output, m.amount, m.path);
    }
    for (const section& s : it.sections)
      if (!s.is_transfer)
        for (std::size_t i = 0; i < s.migration.statements.size(); ++i)
        {
          const MigrationProof::Statement& st = s.migration.statements[i];
          f(st.legacy_key_image, st.pq_output, s.amounts[i].amount, st.path);
        }
  }

  std::vector<std::uint8_t> bytes_of(const node32& a) { return std::vector<std::uint8_t>(a.begin(), a.end()); }

  bool write_file(const std::string& path, const void* data, std::size_t size)
  {
    const std::string next = path + ".tmp";
    {
      std::ofstream f(next, std::ios::binary | std::ios::trunc);
      f.write(static_cast<const char*>(data), size);
      f.flush();
      if (!f)
        return false;
    }
    return std::rename(next.c_str(), path.c_str()) == 0;
  }

  bool read_file(const std::string& path, std::string& data)
  {
    std::ifstream f(path, std::ios::binary);
    if (!f)
      return false;
    data.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return !f.bad();
  }

  bool all_empty(const std::vector<std::string>& reasons)
  {
    for (const std::string& r : reasons)
      if (!r.empty())
        return false;
    return true;
  }

  std::string first_of(const std::vector<std::string>& reasons)
  {
    for (const std::string& r : reasons)
      if (!r.empty())
        return r;
    return "";
  }

  // for the answer to the one who sent it: why each part of an item was refused, if any was
  std::string part_reason(const std::vector<std::string>& reasons, std::size_t i, bool accepted)
  {
    if (accepted)
      return "";
    return i < reasons.size() && !reasons[i].empty() ? reasons[i] : "another part of the same proof was refused";
  }

  void describe(const section& s, const std::vector<std::string>& reasons, std::size_t at, bool accepted,
                std::uint64_t ms, const std::string& id, std::vector<migrate_item>& items)
  {
    for (std::size_t i = 0; i < s.migration.statements.size(); ++i)
    {
      const MigrationProof::Statement& st = s.migration.statements[i];
      migrate_item m = {};
      m.accepted = accepted;
      m.reason = part_reason(reasons, at + i, accepted);
      m.verify_ms = ms;
      m.id = id;
      m.key_image = to_hex(st.legacy_key_image.bytes);
      m.legacy_root = to_hex(s.migration.root);
      m.pq_owner_commitment = to_hex(st.pq_output.owner_commitment.bytes);
      m.pq_amount_commitment = to_hex(st.pq_output.amount_commitment.bytes);
      if (i < s.amounts.size())
        m.amount = s.amounts[i].amount;
      items.push_back(m);
    }
  }

  void describe(const section& s, const std::vector<std::string>& reasons, std::size_t at, bool accepted,
                std::uint64_t ms, const std::string& id, transfer_result& result)
  {
    result = {};
    result.accepted = accepted;
    result.reason = part_reason(reasons, at, accepted);
    result.id = id;
    result.verify_ms = ms;
    result.fee = s.transfer.fee;
    result.pq_root = to_hex(s.transfer.pq_root);
    for (const pq32& k : s.transfer.key_images)
      result.key_images.push_back(to_hex(k));
  }
}

manager* g_manager = nullptr;

// the locks of the transaction pool and the chain, as long as it lives. Without the first one another thread could be
// in the middle of adding blocks that this one does not see yet
class manager::chain_guard
{
public:
  explicit chain_guard(cryptonote::core& core) : m_core(core) { m_core.lock_pool_and_chain(); }
  ~chain_guard() { m_core.unlock_pool_and_chain(); }
  chain_guard(const chain_guard&) = delete;
  chain_guard& operator=(const chain_guard&) = delete;

private:
  cryptonote::core& m_core;
};

manager::manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay, const std::string& verifier,
                 bool require_zk, std::uint64_t block_bytes)
  : m_core(core)
  , m_data_dir(data_dir)
  , m_items_dir((boost::filesystem::path(data_dir) / "pq_items").string())
  , m_verifier(verifier)
  , m_require_zk(require_zk)
  , m_block_bytes(block_bytes)
  , m_loaded(false)
  , m_applying(nullptr)
  , m_legacy_state()
  , m_legacy_height(0)
  , m_migration_state()
  , m_pq_state()
  , m_frozen_changed(true)
  , m_pool_changed(true)
  , m_cookie(0)
  , m_ask_again(false)
{
  m_root.fill(0);
  MigrationConfig::delay = delay;
  g_manager = this;
  MigrationProof::zk_verify_hook = &manager::zk_hook;
  PQTransferProof::verify_hook = &manager::transfer_hook;
  refresh_pq_tree();
  pq_items::current() = this;
}

manager::~manager()
{
  if (g_manager == this)
  {
    pq_items::current() = nullptr;
    g_manager = nullptr;
    MigrationProof::zk_verify_hook = nullptr;
    PQTransferProof::verify_hook = nullptr;
  }
}

// ---- the items on disk

std::string manager::item_path(const crypto::hash& id, const char* extension) const
{
  return (boost::filesystem::path(m_items_dir) / (to_hex(id) + extension)).string();
}

bool manager::save_item(const crypto::hash& id, const item& it) const
{
  std::string out(file_magic, sizeof(file_magic));
  put_u64(out, it.received);
  put_u8(out, it.keep ? 1 : 0);
  put_array(out, it.cover);
  put_array(out, it.proof_hash);
  put_u64(out, it.bytes);
  const std::string body = item_body(it);
  put_u64(out, body.size());
  out += body;
  if (write_file(item_path(id, ".item"), out.data(), out.size()))
    return true;
  MERROR("PQ: failed to write item " << to_hex(id));
  return false;
}

bool manager::load_items(std::string& error)
{
  if (m_loaded)
    return true;
  namespace fs = boost::filesystem;
  try
  {
    fs::create_directories(m_items_dir);
    std::vector<fs::path> proofs;
    for (fs::directory_iterator f(m_items_dir), end; f != end; ++f)
    {
      const fs::path path = f->path();
      const std::string extension = path.extension().string();
      crypto::hash id;
      if (extension == ".tmp")
      {
        fs::remove(path);
        continue;
      }
      if (!epee::string_tools::hex_to_pod(path.stem().string(), id))
        continue;
      if (extension == ".proof")
        proofs.push_back(path);
      if (extension == ".cover")
        m_covers.insert(pod32(id));
      if (extension != ".item")
        continue;

      std::string data, body;
      item it = {};
      bool ok = read_file(path.string(), data) && data.size() > sizeof(file_magic)
             && std::memcmp(data.data(), file_magic, sizeof(file_magic)) == 0;
      if (ok)
      {
        reader r{data, sizeof(file_magic), false};
        it.received = r.u64();
        it.keep = r.u8() != 0;
        r.array(it.cover);
        r.array(it.proof_hash);
        it.bytes = r.u64();
        std::vector<std::uint8_t> b;
        r.bytes(b);
        body.assign(b.begin(), b.end());
        ok = !r.failed && r.pos == data.size() && read_body(body, it) && it.bytes >= 8 + body.size()
             && item_id(body, it.proof_hash, it.bytes - 8 - body.size()) == id;
      }
      if (!ok || (!it.clear && it.cover == no_cover && !fs::exists(item_path(id, ".proof"))))
      {
        MERROR("PQ: " << path.string() << " is damaged or has no proof: left out");
        continue;
      }
      m_items.emplace(id, std::move(it));
    }
    for (const fs::path& path : proofs)
    {
      crypto::hash id;
      if (epee::string_tools::hex_to_pod(path.stem().string(), id) && m_items.count(id) == 0)
        fs::remove(path);
    }
  }
  catch (const std::exception& e)
  {
    error = std::string("reading ") + m_items_dir + " failed: " + e.what();
    return false;
  }
  m_loaded = true;
  if (!m_items.empty())
    MGINFO("PQ: read " << m_items.size() << " items from " << m_items_dir);
  return true;
}

std::uint64_t manager::store_bytes() const
{
  std::uint64_t n = 0;
  boost::system::error_code ec;
  for (boost::filesystem::directory_iterator f(m_items_dir, ec), end; !ec && f != end; f.increment(ec))
  {
    boost::system::error_code size_ec;
    const std::uint64_t size = boost::filesystem::file_size(f->path(), size_ec);
    if (!size_ec)
      n += size;
  }
  return n;
}

// ---- the state as a function of the chain

bool manager::prepare(std::string& error)
{
  static const bool blake2s_ok = pq_blake2s::self_test();
  if (!blake2s_ok)
  {
    error = "BLAKE2s self-test failed: this build cannot hash the PQ output tree";
    return false;
  }
  return load_items(error) && catch_up(error);
}

bool manager::catch_up(std::string& error)
{
  try
  {
    const cryptonote::BlockchainDB& db = m_core.get_blockchain_storage().get_db();
    const std::uint64_t height = db.height();
    // the blocks both have; a block's ID covers all blocks before it, so mostly one look is enough
    std::uint64_t same = std::min<std::uint64_t>(m_blocks.size(), height);
    while (same > 0 && m_blocks[same - 1].id != db.get_block_hash_from_height(same - 1))
      --same;
    if (same == height && same == m_blocks.size())
    {
      if (m_frozen_changed)
        refresh_frozen();
      return true;
    }
    undo_blocks(same);
    for (std::uint64_t h = same; h < height; ++h)
    {
      const crypto::hash id = db.get_block_hash_from_height(h);
      const cryptonote::block b = db.get_block_from_height(h);
      std::vector<cryptonote::transaction> txs(b.tx_hashes.size());
      std::vector<const cryptonote::transaction*> list;
      for (std::size_t i = 0; i < txs.size(); ++i)
      {
        if (!db.get_pruned_tx(b.tx_hashes[i], txs[i]))
        {
          error = "missing tx " + to_hex(b.tx_hashes[i]);
          return false;
        }
        list.push_back(&txs[i]);
      }
      if (!add_block(b, id, list, error))
      {
        error = "block " + std::to_string(h) + " of the chain has wrong PQ items: " + error;
        return false;
      }
    }
    chain_changed();
    return true;
  }
  catch (const std::exception& e)
  {
    error = std::string("reading the chain failed: ") + e.what();
    return false;
  }
}

bool manager::add_block(const cryptonote::block& b, const crypto::hash& id,
                        const std::vector<const cryptonote::transaction*>& txs, std::string& reason)
{
  std::vector<crypto::hash> ids;
  if (!cryptonote::get_pq_items_from_tx_extra(b.miner_tx.extra, ids) || ids.size() > max_block_items)
  {
    reason = "the list of items is malformed";
    return false;
  }

  // first what the block does on the legacy side: its outputs in chain order, the miner transaction's first
  frontier<node32> tree;
  if (!m_blocks.empty())
    tree.branch = m_blocks.back().branch;
  tree.size = m_leaves.size();
  count_miner_tx(b.miner_tx, m_legacy_state);
  read_legacy_tx(b.miner_tx, m_legacy_state);
  for (const cryptonote::transaction* tx : txs)
  {
    m_legacy_state.supply -= cryptonote::get_tx_fee(*tx);
    read_legacy_tx(*tx, m_legacy_state);
  }
  while (m_leaves.size() < m_legacy_state.outputs.size())
  {
    m_leaves.push_back(leaf_hash(m_legacy_state.outputs[m_leaves.size()]));
    tree.append(m_leaves.back());
  }

  // then its items, in order
  std::uint64_t bytes = 0;
  for (const crypto::hash& i : ids)
  {
    std::string why;
    const auto found = m_items.find(i);
    if (found == m_items.end())
      why = "this node does not have it";
    else if (m_mined.count(i) != 0)
      why = "an earlier block has it";
    else if ((bytes += found->second.bytes) > m_block_bytes)
      why = "the items are bigger together than a block may hold";
    else
    {
      std::vector<std::string> reasons;
      if (!apply_item(i, found->second, false, reasons))
        why = first_of(reasons);
    }
    if (!why.empty())
    {
      reason = "item " + to_hex(i) + ": " + why;
      rewind();
      return false;
    }
  }

  // last the time, so that whether an item is right does not depend on the block's timestamp
  if (b.timestamp > m_migration_state.time)
  {
    MigrationTransaction t = {};
    t.type = MigrationTransactionType::time_update;
    t.time_update.time = b.timestamp;
    if (!apply_migration_transactions(m_legacy_state, m_migration_state, m_pq_state, {t}))
    {
      reason = "the time was refused";
      rewind();
      return false;
    }
    refresh_pq_tree();
  }

  block_mark mark = {};
  mark.id = id;
  mark.outputs = m_legacy_state.outputs.size();
  mark.used_key_images = m_legacy_state.used_key_images.size();
  mark.supply = m_legacy_state.supply;
  mark.root = tree.root();
  mark.branch = tree.branch;
  mark.migration_merges = m_migration_state.applied_migration_transactions.size();
  mark.pq_merges = m_pq_state.applied_transactions.size();
  mark.items = ids;
  m_root = mark.root;
  m_known_roots.emplace(mark.root, m_blocks.size());
  for (const crypto::hash& i : ids)
    m_mined.emplace(i, m_blocks.size());
  if (!ids.empty())
    m_frozen_changed = true;
  m_blocks.push_back(std::move(mark));
  m_legacy_height = m_blocks.size();
  return true;
}

void manager::undo_blocks(std::uint64_t height)
{
  if (m_blocks.size() <= height)
    return;
  while (m_blocks.size() > height)
  {
    const block_mark& mark = m_blocks.back();
    const auto root = m_known_roots.find(mark.root);
    if (root != m_known_roots.end() && root->second == m_blocks.size() - 1)
      m_known_roots.erase(root);
    for (const crypto::hash& i : mark.items)
    {
      m_mined.erase(i);
      m_returned.push_back(i);
      // this node may come back to the block, so the item has to stay
      const auto found = m_items.find(i);
      if (found != m_items.end() && !found->second.keep)
      {
        found->second.keep = true;
        save_item(i, found->second);
      }
      m_frozen_changed = true;
    }
    m_blocks.pop_back();
  }
  rewind();
  m_pool_changed = true;
}

void manager::rewind()
{
  static const block_mark none = {};
  const block_mark& top = m_blocks.empty() ? none : m_blocks.back();
  undo_merges(top.migration_merges, top.pq_merges);
  m_legacy_state.outputs.resize(top.outputs);
  m_legacy_state.used_key_images.resize(top.used_key_images);
  m_legacy_state.supply = top.supply;
  m_leaves.resize(top.outputs);
  m_root = top.root;
  m_legacy_height = m_blocks.size();
}

void manager::undo_merges(std::uint64_t migration_merges, std::uint64_t pq_merges)
{
  if (m_migration_state.applied_migration_transactions.size() == migration_merges
      && m_pq_state.applied_transactions.size() == pq_merges)
    return;
  if (!rollback_migration_transactions(m_migration_state, m_pq_state, migration_merges)
      || !rollback_pq_transactions(m_pq_state, pq_merges))
    MERROR("PQ: the state could not go back to " << migration_merges << " and " << pq_merges << " merges");
  // at once: other outputs may take the same places
  const std::size_t left = m_pq_state.outputs.size();
  if (m_pq_leaves.size() > left)
    m_pq_leaves.resize(left);
  for (auto root = m_pq_roots.begin(); root != m_pq_roots.end();)
    root = root->second > left ? m_pq_roots.erase(root) : std::next(root);
}

void manager::refresh_pq_tree()
{
  if (m_pq_roots.empty())
    m_pq_roots.emplace(frontier<pq32, true>().root(), 0);
  const std::vector<PQOwnedOutput>& outputs = m_pq_state.outputs;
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

void manager::refresh_frozen()
{
  if (!m_frozen_changed)
    return;
  m_frozen_changed = false;
  std::vector<crypto::key_image> all;
  for (const std::vector<MigrationTransaction>& merge : m_migration_state.applied_migration_transactions)
    for (const MigrationTransaction& t : merge)
      if (t.type == MigrationTransactionType::legacy_output)
        all.push_back(from32<crypto::key_image>(t.legacy_output.legacy_key_image.bytes));
  if (!pq_frozen::replace(all))
    MERROR("PQ migration: failed to write the frozen key images");
}

// ---- one item on top of the state

bool manager::apply_item(const crypto::hash& id, const item& it, bool for_pool, std::vector<std::string>& reasons)
{
  const std::uint64_t migration_merges = m_migration_state.applied_migration_transactions.size();
  const std::uint64_t pq_merges = m_pq_state.applied_transactions.size();
  reasons.clear();
  m_applying = &it;
  if (it.clear)
    reasons.push_back(apply_migration(it.clear_migration, for_pool));
  for (const section& s : it.sections)
  {
    if (s.is_transfer)
    {
      reasons.push_back(apply_transfer(id, s));
      continue;
    }
    for (std::size_t i = 0; i < s.migration.statements.size(); ++i)
    {
      if (m_known_roots.count(s.migration.root) == 0)
      {
        reasons.push_back(unknown_legacy_root);
        continue;
      }
      const MigrationProof::Statement& statement = s.migration.statements[i];
      MigrationTransaction t = {};
      t.type = MigrationTransactionType::legacy_output;
      t.legacy_output.legacy_key_image = statement.legacy_key_image;
      t.legacy_output.pq_output = statement.pq_output;
      if (i < s.notes.size())
        t.legacy_output.pq_output.note.bytes = s.notes[i];
      t.legacy_output.path = statement.path;
      t.legacy_output.amount = s.amounts[i].amount;
      t.legacy_output.amount_randomness.bytes = bytes_of(s.amounts[i].randomness);
      // the state keeps the item's ID for its proof
      t.legacy_output.proof.zk_proof = bytes_of(pod32(id));
      reasons.push_back(apply_migration(t, for_pool));
    }
  }
  m_applying = nullptr;
  if (all_empty(reasons))
    return true;
  undo_merges(migration_merges, pq_merges);
  return false;
}

std::string manager::apply_migration(const MigrationTransaction& t, bool for_pool)
{
  const MigrationLegacyOutputTransaction& m = t.legacy_output;
  std::string reason;
  if (!shown_amount_matches(m))
    return "the amount shown is not the one in the proof";
  if (keys_closed(m.path, reason) || not_round(m.amount, reason))
    return reason;
  const MigrationStatus before = migration_status(m_legacy_state, m_migration_state, m.legacy_key_image);
  if (before.type == MigrationStatusType::spent)
    return "the legacy output is spent";
  if (before.type == MigrationStatusType::migrated)
    return "already migrated";
  if (for_pool && spend_in_pool(m.legacy_key_image))
    return "a legacy spend of this output is in the pool";
  if (!apply_migration_transactions(m_legacy_state, m_migration_state, m_pq_state, {t}))
    return refusal(m, before.type);
  refresh_pq_tree();
  return "";
}

std::string manager::apply_transfer(const crypto::hash& id, const section& s)
{
  const proved_transfer& proved = s.transfer;
  if (m_pq_roots.count(proved.pq_root) == 0)
    return unknown_pq_root;
  for (const pq32& k : proved.key_images)
    for (const PQKeyImage& used : m_pq_state.used_key_images)
      if (used.bytes == bytes_of(k))
        return "a key image is used already: " + to_hex(k);

  PQTransaction t = {};
  t.type = PQTransactionType::transfer;
  for (const pq32& k : proved.key_images)
    t.transfer.key_images.push_back({bytes_of(k)});
  for (std::size_t i = 0; i < proved.outputs.size(); ++i)
  {
    PQOwnedOutput o;
    o.owner_commitment.bytes = bytes_of(proved.outputs[i].first);
    o.amount_commitment.bytes = bytes_of(proved.outputs[i].second);
    o.note.bytes = s.notes[i];
    t.transfer.outputs.push_back(o);
  }
  t.transfer.fee = proved.fee;
  t.transfer.proof = bytes_of(pod32(id));
  if (!apply_pq_transactions(m_pq_state, {t}))
    return "refused by the PQ state";
  refresh_pq_tree();
  return "";
}

bool manager::keys_closed(MigrationPath path, std::string& reason) const
{
  if (path == MigrationPath::seed || !pq_frozen::keys_closed(m_legacy_height))
    return false;
  reason = "migrations without the seed closed at height " + std::to_string(pq_frozen::close_height());
  return true;
}

bool manager::not_round(std::uint64_t amount, std::string& reason) const
{
  // after the closing height nobody can split coins any more, so the rule would shut out all who did not
  if (!pq_frozen::round_amounts() || pq_frozen::keys_closed(m_legacy_height) || is_round_amount(amount))
    return false;
  reason = "only round amounts may migrate: 1, 2 or 5 times a power of ten, from 0.01 to 10,000 XMR (pq-wallet split)";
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

// MigrationProof::verify on a STARK proof: pq-verify accepted the proof of the item at hand, and this is one of its
// statements
bool manager::zk_hook(const MigrationProof::Statement& statement, const std::vector<std::uint8_t>& proof)
{
  const item* const it = g_manager ? g_manager->m_applying : nullptr;
  if (!it || it->clear || proof.empty())
    return false;
  for (const section& s : it->sections)
    for (const MigrationProof::Statement& p : s.migration.statements)
      if (p.legacy_key_image.bytes == statement.legacy_key_image.bytes && p.path == statement.path
          && p.pq_output.owner_commitment.bytes == statement.pq_output.owner_commitment.bytes
          && p.pq_output.amount_commitment.bytes == statement.pq_output.amount_commitment.bytes)
        return true;
  return false;
}

// PQTransferProof::verify: pq-verify accepted the proof of the item at hand, against a root of the PQ output tree, for
// exactly this transfer's key images, outputs, fee and notes
bool manager::transfer_hook(const PQState& state, const PQTransferTransaction& transfer)
{
  const item* const it = g_manager ? g_manager->m_applying : nullptr;
  if (!it || transfer.proof.empty())
    return false;
  std::vector<std::vector<std::uint8_t>> notes;
  for (const PQOwnedOutput& o : transfer.outputs)
    notes.push_back(o.note.bytes);
  const auto matches = [&](const proved_transfer& proved) {
    const auto root = g_manager->m_pq_roots.find(proved.pq_root);
    if (root == g_manager->m_pq_roots.end() || root->second > state.outputs.size())
      return false;
    if (proved.fee != transfer.fee || proved.key_images.size() != transfer.key_images.size()
        || proved.outputs.size() != transfer.outputs.size())
      return false;
    for (std::size_t i = 0; i < proved.key_images.size(); ++i)
      if (transfer.key_images[i].bytes != bytes_of(proved.key_images[i]))
        return false;
    for (std::size_t i = 0; i < proved.outputs.size(); ++i)
      if (transfer.outputs[i].owner_commitment.bytes != bytes_of(proved.outputs[i].first)
          || transfer.outputs[i].amount_commitment.bytes != bytes_of(proved.outputs[i].second))
        return false;
    return notes_hash(notes) == proved.notes_hash;
  };
  for (const section& s : it->sections)
    if (s.is_transfer && matches(s.transfer))
      return true;
  return false;
}

// ---- the pool

void manager::drop_unused_covers()
{
  std::unordered_set<crypto::hash> used;
  for (const auto& i : m_items)
    if (i.second.cover != no_cover)
      used.insert(from32<crypto::hash>(i.second.cover));
  for (auto c = m_covers.begin(); c != m_covers.end();)
  {
    const crypto::hash id = from32<crypto::hash>(*c);
    if (used.count(id) != 0)
    {
      ++c;
      continue;
    }
    boost::system::error_code ec;
    boost::filesystem::remove(item_path(id, ".cover"), ec);
    c = m_covers.erase(c);
  }
}

void manager::refresh_pool()
{
  if (!m_pool_changed)
    return;
  m_pool_changed = false;

  const std::uint64_t now = now_us();
  bool bundle_gone = false;
  std::vector<std::pair<std::uint64_t, crypto::hash>> waiting;
  for (auto it = m_items.begin(); it != m_items.end();)
  {
    if (m_mined.count(it->first) == 0)
    {
      if (!it->second.keep && it->second.received + max_pool_wait < now)
      {
        boost::system::error_code ec;
        boost::filesystem::remove(item_path(it->first, ".item"), ec);
        boost::filesystem::remove(item_path(it->first, ".proof"), ec);
        bundle_gone = bundle_gone || it->second.cover != no_cover;
        it = m_items.erase(it);
        continue;
      }
      waiting.emplace_back(it->second.received, it->first);
    }
    ++it;
  }
  if (bundle_gone)
    drop_unused_covers();
  std::sort(waiting.begin(), waiting.end(), [](const std::pair<std::uint64_t, crypto::hash>& a,
                                               const std::pair<std::uint64_t, crypto::hash>& b) {
    return a.first != b.first ? a.first < b.first : std::memcmp(&a.second, &b.second, sizeof(crypto::hash)) < 0;
  });

  std::vector<crypto::hash> pool;
  for (const auto& w : waiting)
  {
    std::vector<std::string> reasons;
    if (apply_item(w.second, m_items.at(w.second), true, reasons))
      pool.push_back(w.second);
  }
  rewind();

  m_pool_migrations.clear();
  m_pool_spends.clear();
  std::vector<crypto::key_image> key_images;
  for (const crypto::hash& id : pool)
  {
    const item& it = m_items.at(id);
    each_migration(it, [&](const LegacyKeyImage& key_image, const PQOwnedOutput& output, std::uint64_t amount, MigrationPath path) {
      status_item s = {};
      s.key_image = to_hex(key_image.bytes);
      s.status = "in_pool";
      s.waiting_time_left = path == MigrationPath::seed ? 0 : MigrationConfig::delay;
      s.amount = amount;
      s.pq_owner_commitment = to_hex(output.owner_commitment.bytes);
      s.pq_amount_commitment = to_hex(output.amount_commitment.bytes);
      m_pool_migrations[key_image.bytes] = s;
      key_images.push_back(from32<crypto::key_image>(key_image.bytes));
    });
    for (const section& s : it.sections)
      for (const pq32& k : s.transfer.key_images)
        m_pool_spends.insert(k);
  }
  pq_frozen::set_waiting(key_images);
  if (pool != m_pool)
  {
    m_pool.swap(pool);
    ++m_cookie;
  }
}

bool manager::fits_pool(const crypto::hash& id, const item& it, std::vector<std::string>& reasons)
{
  refresh_pool();
  for (const crypto::hash& p : m_pool)
  {
    std::vector<std::string> none;
    apply_item(p, m_items.at(p), true, none);
  }
  const bool ok = apply_item(id, it, true, reasons);
  rewind();
  return ok;
}

void manager::refuse(const crypto::hash& id, const std::vector<std::string>& reasons, bool for_now)
{
  for (const std::string& r : reasons)
    for_now = for_now || r == unknown_legacy_root || r == unknown_pq_root;
  if (m_refused.size() >= 20000)
    m_refused.clear();
  m_refused[id] = for_now;
}

void manager::chain_changed()
{
  refresh_frozen();
  m_pool_changed = true;
  // the chain may have the roots of these now
  for (auto it = m_refused.begin(); it != m_refused.end();)
  {
    m_ask_again = m_ask_again || it->second;
    it = it->second ? m_refused.erase(it) : std::next(it);
  }
}

pq_items::taken manager::take(const crypto::hash& id, item it, const std::vector<std::uint8_t>& proof, bool for_block,
                              std::vector<std::string>& reasons, std::string& error)
{
  const auto have = m_items.find(id);
  if (have != m_items.end())
  {
    if (for_block && !have->second.keep)
    {
      have->second.keep = true;
      save_item(id, have->second);
    }
    return pq_items::taken::known;
  }
  const bool fits = fits_pool(id, it, reasons);
  if (!for_block)
  {
    std::uint64_t bytes = it.bytes;
    for (const crypto::hash& p : m_pool)
      bytes += m_items.at(p).bytes;
    if (it.bytes > max_item_bytes || it.bytes > m_block_bytes)
      error = "the item is bigger than a message or a block may be";
    else if (bytes > max_pool_bytes)
      error = "the pool is full";
    if (!fits || !error.empty())
    {
      refuse(id, reasons, fits && it.bytes <= m_block_bytes);
      return pq_items::taken::refused;
    }
  }
  it.received = now_us();
  it.keep = for_block;
  if ((!it.clear && !write_file(item_path(id, ".proof"), proof.data(), proof.size())) || !save_item(id, it))
  {
    error = "cannot write to " + m_items_dir;
    return pq_items::taken::refused;
  }
  m_items.emplace(id, std::move(it));
  m_pool_changed = true;
  refresh_pool();
  return fits ? pq_items::taken::pooled : pq_items::taken::kept;
}

bool manager::enter(item& it, const std::vector<std::uint8_t>& proof, std::vector<std::string>& reasons, std::string& id_hex,
                    std::string& error)
{
  const std::string body = item_body(it);
  it.proof_hash = keccak_of(proof.data(), proof.size());
  it.bytes = 8 + body.size() + proof.size();
  it.cover = no_cover;
  const crypto::hash id = item_id(body, it.proof_hash, proof.size());
  id_hex = to_hex(id);
  bool pooled = false;
  {
    const chain_guard chain(m_core);
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    if (!prepare(error))
      return false;
    if (body.size() > max_body_bytes)
      error = "the notes are too big";
    else
    {
      const pq_items::taken t = take(id, it, proof, false, reasons, error);
      pooled = t == pq_items::taken::pooled;
      // sent before: say what has become of it
      if (t == pq_items::taken::known)
        fits_pool(id, it, reasons);
    }
  }
  if (!error.empty())
    return false;
  if (pooled && !it.clear)
    m_core.get_protocol()->relay_pq_item(id);
  return true;
}

// ---- what the chain asks (pq_items.h)

void manager::follow_chain()
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::string error;
  if (!prepare(error))
    MERROR("PQ: " << error);
}

std::vector<crypto::hash> manager::missing(const cryptonote::block& b)
{
  std::vector<crypto::hash> ids, result;
  // a malformed list is refused with the block, not here
  if (!cryptonote::get_pq_items_from_tx_extra(b.miner_tx.extra, ids) || ids.size() > max_block_items)
    return result;
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::string error;
  if (!load_items(error))
    MERROR("PQ: " << error);
  for (const crypto::hash& id : ids)
    if (m_items.count(id) == 0)
      result.push_back(id);
  return result;
}

bool manager::check_block(const cryptonote::block& b, const crypto::hash& id,
                          const std::vector<std::pair<cryptonote::transaction, cryptonote::blobdata>>& txs,
                          std::string& reason)
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(reason))
    return false;
  std::vector<const cryptonote::transaction*> list;
  for (const auto& tx : txs)
    list.push_back(&tx.first);
  // the state then has the block already; if the chain does not take it after all, follow_chain drops it again
  if (!add_block(b, id, list, reason))
    return false;
  chain_changed();
  return true;
}

std::vector<crypto::hash> manager::pick(const std::vector<crypto::key_image>& spent)
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::vector<crypto::hash> picked;
  std::string error;
  if (!prepare(error))
  {
    MERROR("PQ: " << error);
    return picked;
  }
  refresh_pool();
  const std::unordered_set<crypto::key_image> in_block(spent.begin(), spent.end());
  std::uint64_t bytes = 0;
  for (const crypto::hash& id : m_pool)
  {
    const item& it = m_items.at(id);
    // others could not get it from this node
    if (it.clear && !m_core.offline())
      continue;
    if (picked.size() == max_block_items || bytes + it.bytes > m_block_bytes)
      continue;
    bool conflict = false;
    each_migration(it, [&](const LegacyKeyImage& key_image, const PQOwnedOutput&, std::uint64_t, MigrationPath) {
      conflict = conflict || in_block.count(from32<crypto::key_image>(key_image.bytes)) != 0;
    });
    std::vector<std::string> reasons;
    if (conflict || !apply_item(id, it, false, reasons))
      continue;
    bytes += it.bytes;
    picked.push_back(id);
  }
  rewind();
  return picked;
}

// ---- what the network asks (pq_items.h)

std::vector<crypto::hash> manager::pool()
{
  std::vector<crypto::hash> ids;
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::string error;
  if (!prepare(error))
  {
    MERROR("PQ: " << error);
    return ids;
  }
  refresh_pool();
  for (const crypto::hash& id : m_pool)
    if (!m_items.at(id).clear)
      ids.push_back(id);
  return ids;
}

std::vector<crypto::hash> manager::returned()
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::vector<crypto::hash> ids;
  for (const crypto::hash& id : m_returned)
  {
    const auto it = m_items.find(id);
    if (it != m_items.end() && m_mined.count(id) == 0 && !it->second.clear)
      ids.push_back(id);
  }
  m_returned.clear();
  return ids;
}

bool manager::ask_again()
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  const bool ask = m_ask_again;
  m_ask_again = false;
  return ask;
}

bool manager::settled(const crypto::hash& id)
{
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  std::string error;
  return load_items(error) && (m_items.count(id) != 0 || m_covers.count(pod32(id)) != 0 || m_refused.count(id) != 0);
}

bool manager::get(const crypto::hash& id, std::string& blob, crypto::hash& bundle)
{
  std::string body, proof;
  bool is_cover = false;
  bundle = crypto::null_hash;
  blob.clear();
  {
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    std::string error;
    if (!load_items(error))
      return false;
    const auto it = m_items.find(id);
    if (m_covers.count(pod32(id)) != 0)
      is_cover = true;
    else if (it == m_items.end() || it->second.clear)
      return false;
    else if (it->second.cover != no_cover)
      bundle = from32<crypto::hash>(it->second.cover);
    else
      body = item_body(it->second);
  }
  if (bundle != crypto::null_hash)
    return true;
  if (is_cover)
    return read_file(item_path(id, ".cover"), blob) && !blob.empty();
  if (!read_file(item_path(id, ".proof"), proof) || proof.empty())
    return false;
  blob.reserve(8 + body.size() + proof.size());
  put_u64(blob, body.size());
  blob += body;
  blob += proof;
  return true;
}

std::vector<crypto::hash> manager::ids_of(const std::string& blob) const
{
  std::vector<crypto::hash> ids;
  std::string body;
  std::size_t proof_at = 0;
  bundled items;
  if (is_bundle(blob))
  {
    if (!read_bundle(blob, items, proof_at))
      return ids;
    ids.push_back(from32<crypto::hash>(keccak_of(blob)));
    for (const auto& i : items)
      ids.push_back(i.first);
  }
  else if (split_blob(blob, body, proof_at))
    ids.push_back(item_id(body, keccak_of(blob.data() + proof_at, blob.size() - proof_at), blob.size() - proof_at));
  return ids;
}

bool manager::wants_bundle(const std::vector<std::pair<crypto::hash, item>>& items, bool for_block,
                           std::vector<std::string>& reasons)
{
  for (const auto& i : items)
  {
    const auto have = m_items.find(i.first);
    if (have != m_items.end() ? m_mined.count(i.first) != 0 && have->second.cover == no_cover
                              : for_block || fits_pool(i.first, i.second, reasons))
      return true;
  }
  return false;
}

bool manager::take_bundle(const std::string& blob, const std::vector<std::pair<crypto::hash, item>>& items,
                          bool for_block, bool& news, std::string& error)
{
  const node32 id = keccak_of(blob);
  if (!write_file(item_path(from32<crypto::hash>(id), ".cover"), blob.data(), blob.size()))
  {
    error = "cannot write to " + m_items_dir;
    return false;
  }
  m_covers.insert(id);
  std::size_t dropped = 0;
  std::unordered_set<crypto::hash> added;
  for (const auto& i : items)
  {
    const auto have = m_items.find(i.first);
    // one that waits keeps its own proof: whether a block takes it is not known yet
    if (have != m_items.end() && (have->second.cover != no_cover || m_mined.count(i.first) == 0))
      continue;
    item it = have != m_items.end() ? have->second : i.second;
    it.cover = id;
    // also one that does not fit now, for as long as others wait: a block may list it, and this is the proof for it
    it.keep = it.keep || for_block;
    if (have == m_items.end())
      it.received = now_us();
    if (!save_item(i.first, it))
      continue;
    if (have != m_items.end())
    {
      boost::system::error_code ec;
      boost::filesystem::remove(item_path(i.first, ".proof"), ec);
      ++dropped;
    }
    else
      added.insert(i.first);
    m_items[i.first] = std::move(it);
  }
  m_pool_changed = true;
  refresh_pool();
  news = dropped != 0 || std::any_of(m_pool.begin(), m_pool.end(), [&](const crypto::hash& p) { return added.count(p) != 0; });
  MGINFO("PQ: a block proof covers " << items.size() << " transfers: " << dropped << " own proofs dropped, " << added.size()
         << " transfers are new here");
  return true;
}

pq_items::taken manager::add_bundle(const std::string& blob, bool for_block, std::string& reason)
{
  bundled items;
  std::size_t proof_at = 0;
  if (!read_bundle(blob, items, proof_at))
  {
    reason = "it cannot be read";
    return pq_items::taken::bad;
  }
  const crypto::hash id = from32<crypto::hash>(keccak_of(blob));
  const auto known = [&]() {
    std::string error;
    return load_items(error) && m_covers.count(pod32(id)) != 0
        && std::all_of(items.begin(), items.end(), [&](const bundled::value_type& i) { return m_items.count(i.first) != 0; });
  };
  // whether it is any use here: before the proof is checked, and again after it
  const auto useful = [&]() {
    std::vector<std::string> reasons;
    if (!prepare(reason))
      return false;
    if (!for_block && m_refused.count(id) != 0)
      reason = "refused before";
    else if (!wants_bundle(items, for_block, reasons))
    {
      reason = reasons.empty() ? "nothing here needs it" : first_of(reasons);
      refuse(id, reasons);
    }
    return reason.empty();
  };
  {
    const chain_guard chain(m_core);
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    if (known())
      return pq_items::taken::known;
    if (!useful())
      return pq_items::taken::refused;
  }

  std::vector<std::string> lines;
  bool aggregate = false, wrong = false;
  std::uint64_t ms = 0;
  if (!run_verifier_lines(std::vector<std::uint8_t>(blob.begin() + proof_at, blob.end()), lines, aggregate, ms, reason, &wrong))
  {
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    refuse(id, {}, !wrong);
    return wrong ? pq_items::taken::bad : pq_items::taken::refused;
  }
  bool same = aggregate && lines.size() == items.size();
  for (std::size_t i = 0; same && i < lines.size(); ++i)
  {
    section s = {};
    same = read_line(lines[i], s) && s.line == items[i].second.sections[0].line;
  }
  if (!same)
  {
    reason = "it does not say what its proof proves";
    return pq_items::taken::bad;
  }

  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (known())
    return pq_items::taken::known;
  bool news = false;
  if (!useful() || !take_bundle(blob, items, for_block, news, reason))
    return pq_items::taken::refused;
  return news ? pq_items::taken::pooled : pq_items::taken::kept;
}

pq_items::taken manager::add(const std::string& blob, bool for_block, std::string& reason)
{
  reason.clear();
  if (is_bundle(blob))
    return add_bundle(blob, for_block, reason);
  std::string body;
  std::size_t proof_at = 0;
  item it = {};
  bool readable = split_blob(blob, body, proof_at) && read_body(body, it) && !it.clear;
  for (std::size_t i = 0; readable && i < it.sections.size(); ++i)
    readable = section_error(it.sections[i]).empty();
  if (!readable)
  {
    reason = "it cannot be read";
    return pq_items::taken::bad;
  }
  const std::vector<std::uint8_t> proof(blob.begin() + proof_at, blob.end());
  it.proof_hash = keccak_of(proof.data(), proof.size());
  it.bytes = blob.size();
  const crypto::hash id = item_id(body, it.proof_hash, proof.size());

  std::vector<std::string> reasons;
  {
    // before the proof is checked, which takes seconds: is it any use here
    const chain_guard chain(m_core);
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    if (!prepare(reason))
      return pq_items::taken::refused;
    if (m_items.count(id) != 0)
      return take(id, it, proof, for_block, reasons, reason);
    if (!for_block && (m_refused.count(id) != 0 || !fits_pool(id, it, reasons)))
    {
      reason = reasons.empty() ? "refused before" : first_of(reasons);
      if (!reasons.empty())
        refuse(id, reasons);
      return pq_items::taken::refused;
    }
  }

  std::vector<std::string> lines;
  bool aggregate = false, wrong = false;
  std::uint64_t ms = 0;
  if (!run_verifier_lines(proof, lines, aggregate, ms, reason, &wrong))
  {
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    // what could not be checked now may be checked later
    refuse(id, {}, !wrong);
    return wrong ? pq_items::taken::bad : pq_items::taken::refused;
  }
  bool same = aggregate == it.aggregate && lines.size() == it.sections.size();
  for (std::size_t i = 0; same && i < lines.size(); ++i)
  {
    section s = {};
    same = read_line(lines[i], s) && s.line == it.sections[i].line;
  }
  if (!same)
  {
    reason = "it does not say what its proof proves";
    return pq_items::taken::bad;
  }

  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(reason))
    return pq_items::taken::refused;
  const pq_items::taken t = take(id, it, proof, for_block, reasons, reason);
  if (reason.empty())
    reason = first_of(reasons);
  return t;
}

// ---- pq-verify

bool manager::run_verifier_lines(const std::vector<std::uint8_t>& proof, std::vector<std::string>& result,
                                 bool& aggregate, std::uint64_t& ms, std::string& error, bool* wrong)
{
  if (proof.empty())
  {
    error = "empty proof";
    return false;
  }
  if (m_verifier.find('\'') != std::string::npos || m_data_dir.find('\'') != std::string::npos)
  {
    error = "the verifier path and the data directory must not contain a quote";
    return false;
  }
  const std::lock_guard<std::mutex> guard(m_verify_lock);
  const std::string file = (boost::filesystem::path(m_data_dir) / "pq_proof.tmp").string();
  {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(proof.data()), proof.size());
    out.flush();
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

  // OK, OKB, OKT: one proved statement each; OKA <n>: an aggregate of the n lines before it; FAIL: the proof is wrong.
  // The result is the last of these lines. Anything else: the proof was not checked.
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
    if (wrong)
      *wrong = last.compare(0, 5, "FAIL ") == 0;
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

// ---- the RPC calls

bool manager::submit(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                     const std::vector<shown_amount>& amounts, std::vector<migrate_item>& items, std::string& error)
{
  std::vector<std::string> lines;
  bool aggregate = false;
  std::uint64_t ms = 0;
  if (!run_verifier_lines(proof, lines, aggregate, ms, error))
    return false;
  if (aggregate)
  {
    error = "this is an aggregate proof: use pq_submit_aggregate";
    return false;
  }
  item it = {};
  section s = {};
  if (!read_line(lines[0], s))
  {
    error = "cannot read the verifier output: " + lines[0].substr(0, 300);
    return false;
  }
  if (s.is_transfer)
  {
    error = "this is not a migration proof";
    return false;
  }
  s.notes = notes;
  s.amounts = amounts;
  error = section_error(s);
  if (!error.empty())
    return false;
  it.sections.push_back(s);
  std::vector<std::string> reasons;
  std::string id;
  if (!enter(it, proof, reasons, id, error))
    return false;
  describe(s, reasons, 0, all_empty(reasons), ms, id, items);
  return true;
}

bool manager::submit_transfer(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                              transfer_result& result, std::string& error)
{
  std::vector<std::string> lines;
  bool aggregate = false;
  std::uint64_t ms = 0;
  if (!run_verifier_lines(proof, lines, aggregate, ms, error))
    return false;
  if (aggregate)
  {
    error = "this is an aggregate proof: use pq_submit_aggregate";
    return false;
  }
  item it = {};
  section s = {};
  if (!read_line(lines[0], s))
  {
    error = "cannot read the verifier output: " + lines[0].substr(0, 300);
    return false;
  }
  if (!s.is_transfer)
  {
    error = "this is not a transfer proof";
    return false;
  }
  s.notes = notes;
  std::vector<std::string> reasons(1, section_error(s));
  std::string id;
  it.sections.push_back(s);
  if (reasons[0].empty() && !enter(it, proof, reasons, id, error))
    return false;
  describe(s, reasons, 0, all_empty(reasons), ms, id, result);
  return true;
}

bool manager::submit_aggregate(const std::vector<std::uint8_t>& proof,
                               const std::vector<std::vector<std::vector<std::uint8_t>>>& notes,
                               const std::vector<std::vector<shown_amount>>& amounts,
                               std::vector<aggregate_item>& items, std::uint64_t& verify_ms, std::string& error)
{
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
  item it = {};
  it.aggregate = true;
  std::vector<std::string> reasons;
  for (std::size_t i = 0; i < lines.size(); ++i)
  {
    section s = {};
    if (!read_line(lines[i], s))
    {
      error = "cannot read the verifier output: " + lines[i].substr(0, 300);
      return false;
    }
    s.notes = notes[i];
    s.amounts = amounts[i];
    reasons.insert(reasons.end(), s.is_transfer ? 1 : s.migration.statements.size(), section_error(s));
    it.sections.push_back(s);
  }
  std::string id;
  if (all_empty(reasons) && !enter(it, proof, reasons, id, error))
    return false;
  const bool accepted = all_empty(reasons);
  std::size_t at = 0;
  for (const section& s : it.sections)
  {
    aggregate_item a = {};
    a.is_transfer = s.is_transfer;
    if (s.is_transfer)
      describe(s, reasons, at, accepted, verify_ms, id, a.transfer);
    else
      describe(s, reasons, at, accepted, verify_ms, id, a.migrations);
    at += s.is_transfer ? 1 : s.migration.statements.size();
    items.push_back(a);
  }
  return true;
}

bool manager::submit_cover(const std::vector<std::uint8_t>& proof, cover_result& result, std::string& error)
{
  result = {};
  std::vector<std::string> lines;
  bool aggregate = false;
  if (!run_verifier_lines(proof, lines, aggregate, result.verify_ms, error))
    return false;
  if (!aggregate)
  {
    error = "not a block proof: a cover takes a proof made by pq-block-aggregate";
    return false;
  }

  crypto::hash id;
  {
    const chain_guard chain(m_core);
    const std::lock_guard<std::recursive_mutex> guard(m_lock);
    if (!prepare(error))
      return false;
    // the transfers of the chain that came alone, by what their proofs state: root, fee, key images, outputs, notes
    std::unordered_map<std::string, crypto::hash> mined;
    for (const auto& m : m_mined)
    {
      const item& it = m_items.at(m.first);
      if (!it.clear && !it.aggregate && it.sections[0].is_transfer)
        mined.emplace(it.sections[0].line, m.first);
    }
    bundled covered;
    for (std::size_t i = 0; i < lines.size(); ++i)
    {
      section s = {};
      if (!read_line(lines[i], s) || !s.is_transfer)
      {
        error = "a cover takes transfers only: " + lines[i].substr(0, 300);
        return false;
      }
      const auto found = mined.find(s.line);
      if (found == mined.end())
      {
        error = "transfer " + std::to_string(i) + " of the block proof is not in the chain, or differs from it";
        return false;
      }
      const item& it = m_items.at(found->second);
      if (std::any_of(covered.begin(), covered.end(), [&](const bundled::value_type& c) { return c.first == found->second; }))
      {
        error = "the block proof states one transfer twice";
        return false;
      }
      if (it.cover != no_cover)
      {
        error = "transfer " + std::to_string(i) + " of the block proof is covered already";
        return false;
      }
      covered.emplace_back(found->second, it);
    }

    const std::string blob = write_bundle(covered, proof);
    if (blob.size() > max_item_bytes)
    {
      error = "the block proof is bigger than a message may be";
      return false;
    }
    id = from32<crypto::hash>(keccak_of(blob));
    result.store_bytes_before = store_bytes();
    bool news = false;
    if (!take_bundle(blob, covered, true, news, error))
      return false;
    result.covered = covered.size();
    result.bundle_bytes = blob.size();
    result.store_bytes_after = store_bytes();
  }
  m_core.get_protocol()->relay_pq_item(id);
  return true;
}

bool manager::get_outputs(std::uint64_t start, std::uint64_t count, std::vector<pq_output_entry>& outputs,
                          std::uint64_t& total, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  std::vector<const PQTransferTransaction*> from;
  for (const std::vector<PQTransaction>& merge : m_pq_state.applied_transactions)
    for (const PQTransaction& t : merge)
    {
      if (t.type == PQTransactionType::legacy_mint)
        from.push_back(nullptr);
      else
        from.insert(from.end(), t.transfer.outputs.size(), &t.transfer);
    }
  total = m_pq_state.outputs.size();
  const std::uint64_t end = std::min<std::uint64_t>(total, start + std::min<std::uint64_t>(count, 1000));
  for (std::uint64_t i = start; i < end; ++i)
  {
    const PQOwnedOutput& o = m_pq_state.outputs[i];
    std::string kis;
    if (from.at(i))
      for (const PQKeyImage& ki : from[i]->key_images)
        kis += to_hex(ki.bytes);
    outputs.push_back({i, to_hex(o.owner_commitment.bytes), to_hex(o.amount_commitment.bytes), to_hex(o.note.bytes),
                       from[i] ? "transfer" : "legacy_mint", kis});
  }
  return true;
}

bool manager::key_images_spent(const std::vector<std::string>& key_images, std::vector<bool>& spent, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  refresh_pool();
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
    spent.push_back(m_pool_spends.count(k) != 0 || used.count(bytes_of(k)) != 0);
  }
  return true;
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

bool manager::migrate(const migrate_request& request, std::vector<migrate_item>& items, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (!request.build_only && !m_core.offline())
  {
    error = "the witness in the clear must not leave this node, so pq_migrate needs --offline: use pq_build_witness, pq-prove, pq_submit_migration";
    return false;
  }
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
      error = "pq_owner_commitment must be 64 hex characters";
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

    if (keys_closed(request.path, item.reason) || not_round(o.amount, item.reason))
    {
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
    pq_migration::item it = {};
    it.clear = true;
    it.clear_migration = t;
    std::vector<std::string> reasons;
    if (!enter(it, {}, reasons, item.id, item.reason))
      item.reason = "cannot take it: " + item.reason;
    else
    {
      item.accepted = all_empty(reasons);
      item.reason = first_of(reasons);
    }
    items.push_back(item);
  }
  return true;
}

bool manager::status(const std::vector<std::string>& key_images, std::vector<status_item>& items, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  refresh_pool();
  for (const std::string& hex : key_images)
  {
    LegacyKeyImage I;
    if (!parse_key32(hex, I.bytes))
    {
      error = "bad key image: " + hex;
      return false;
    }
    const auto waits = m_pool_migrations.find(I.bytes);
    if (waits != m_pool_migrations.end())
    {
      items.push_back(waits->second);
      continue;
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

bool manager::get_pool(std::vector<pool_entry>& entries, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  refresh_pool();
  for (const crypto::hash& id : m_pool)
  {
    const item& it = m_items.at(id);
    pool_entry e = {};
    e.id = to_hex(id);
    e.kind = it.aggregate ? "aggregate" : !it.clear && it.sections[0].is_transfer ? "transfer" : "migration";
    e.bytes = it.bytes;
    e.received = it.received / 1000000;
    each_migration(it, [&](const LegacyKeyImage& key_image, const PQOwnedOutput&, std::uint64_t, MigrationPath) {
      e.key_images.push_back(to_hex(key_image.bytes));
    });
    for (const section& s : it.sections)
      for (const pq32& k : s.transfer.key_images)
        e.key_images.push_back(to_hex(k));
    entries.push_back(e);
  }
  return true;
}

bool manager::get_block_items(std::uint64_t height, std::vector<std::string>& ids, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  if (height >= m_blocks.size())
  {
    error = "the chain has no block at height " + std::to_string(height);
    return false;
  }
  for (const crypto::hash& id : m_blocks[height].items)
    ids.push_back(to_hex(id));
  return true;
}

bool manager::get_info(info& result, std::string& error)
{
  const chain_guard chain(m_core);
  const std::lock_guard<std::recursive_mutex> guard(m_lock);
  if (!prepare(error))
    return false;
  refresh_pool();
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
  result.round_amounts = pq_frozen::round_amounts();
  result.legacy_root = to_hex(m_root);
  result.zk_migrations = count_zk_migrations(m_migration_state);
  result.pq_merges = m_pq_state.applied_transactions.size();
  result.pq_used_key_images = m_pq_state.used_key_images.size();
  result.pq_transfers = count_transfers(m_pq_state);
  result.pq_covered = 0;
  for (const auto& m : m_mined)
    if (m_items.at(m.first).cover != no_cover)
      ++result.pq_covered;
  result.store_bytes = store_bytes();
  result.block_items = m_mined.size();
  result.pool_items = m_pool.size();
  frontier<pq32, true> tree;
  for (const pq32& leaf : m_pq_leaves)
    tree.append(leaf);
  result.pq_root = to_hex(tree.root());
  return true;
}
}
