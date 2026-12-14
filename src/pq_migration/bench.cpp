// pq-bench: CPU cost of a standard RingCT spend against a PQ migration, in one process, no RPC.
//
// Standard: a 1 input -> 2 output RingCT signature, CLSAG with ring 16 and a Bulletproof+ range proof, made with
// genRctSimple and checked with verRctSemanticsSimple + verRctNonSemanticsSimple (what monerod runs on a tx).
// PQ: one legacy RingCT output migrated on each path: the wallet side (derivation, amount decode, keys, commitment,
// prove) and the verifier side (MigrationProof::verify, which is what the daemon runs on a merge).
//
// The PQ "proof" is still the witness in the clear, so its cost and size are not those of a real post-quantum proof.

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include "crypto/crypto.h"
#include "crypto/hash.h"
extern "C"
{
#include "crypto/crypto-ops.h"
}
#include "device/device.hpp"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "pq_hf16.hpp"
#include "poseidon2.h"

using namespace PQHF16;
using clock_type = std::chrono::steady_clock;

namespace
{
  template <class F>
  double median_ms(int runs, F f)
  {
    std::vector<double> t;
    t.reserve(runs);
    for (int i = 0; i < runs; ++i)
    {
      const auto start = clock_type::now();
      f();
      t.push_back(std::chrono::duration<double, std::milli>(clock_type::now() - start).count());
    }
    std::sort(t.begin(), t.end());
    return t[t.size() / 2];
  }

  template <class T>
  std::array<std::uint8_t, 32> pod32(const T& v)
  {
    std::array<std::uint8_t, 32> out;
    std::memcpy(out.data(), &v, 32);
    return out;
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

  // one legacy output paid to (spend, view), as a sender makes it: short ecdh amount, view tag era
  struct legacy_fixture
  {
    LegacyState state;
    crypto::secret_key spend, view;
    std::vector<std::uint8_t> seed;
    std::uint64_t amount;
  };

  legacy_fixture make_fixture(bool from_seed)
  {
    legacy_fixture f;
    f.seed.resize(32);
    crypto::generate_random_bytes_thread_safe(32, f.seed.data());
    if (from_seed)
      f.spend = reduce_keccak(f.seed.data(), 32);
    else
      f.spend = rct::rct2sk(rct::skGen());
    f.view = reduce_keccak(&f.spend, 32);
    crypto::public_key spend_pub, view_pub;
    crypto::secret_key_to_public_key(f.spend, spend_pub);
    crypto::secret_key_to_public_key(f.view, view_pub);

    crypto::secret_key r;
    crypto::public_key R;
    crypto::generate_keys(R, r);
    crypto::key_derivation D;
    crypto::generate_key_derivation(view_pub, r, D);
    const std::size_t index = 0;
    crypto::public_key P;
    crypto::derive_public_key(D, index, spend_pub, P);
    crypto::ec_scalar k;
    crypto::derivation_to_scalar(D, index, k);

    f.amount = 123456789012;
    rct::key shared;
    std::memcpy(shared.bytes, &k, 32);
    rct::ecdhTuple e = {};
    e.mask = rct::genCommitmentMask(shared);
    e.amount = rct::d2h(f.amount);
    const rct::key commitment = rct::commit(f.amount, e.mask);
    rct::ecdhEncode(e, shared, true);

    // some other outputs around it, so membership is not trivially index 0
    for (int i = 0; i < 1000; ++i)
    {
      LegacyOwnedOutput other = {};
      other.owner_commitment.bytes = pod32(rct::pkGen());
      f.state.outputs.push_back(other);
    }
    LegacyOwnedOutput L = {};
    L.owner_commitment.bytes = pod32(P);
    L.tx_key.bytes = pod32(R);
    L.tx_key_valid = true;
    L.index = index;
    std::memcpy(L.encrypted_amount.bytes.data(), e.amount.bytes, 8);
    L.encrypted_amount_valid = true;
    std::memcpy(L.amount_commitment.bytes.data(), commitment.bytes, 32);
    L.amount_commitment_valid = true;
    f.state.outputs.push_back(L);
    return f;
  }

  struct migration
  {
    MigrationProof::Statement statement;
    MigrationProof::Proof proof;
  };

  // the wallet side: everything from the keys and the chain output to a proved migration
  bool make_migration(const legacy_fixture& f, MigrationPath path, migration& m)
  {
    const std::uint64_t j = f.state.outputs.size() - 1;
    const LegacyOwnedOutput& L = f.state.outputs[j];
    crypto::public_key R, P;
    std::memcpy(&R, L.tx_key.bytes.data(), 32);
    std::memcpy(&P, L.owner_commitment.bytes.data(), 32);
    crypto::key_derivation D;
    if (!crypto::generate_key_derivation(R, f.view, D))
      return false;
    crypto::ec_scalar k;
    crypto::derivation_to_scalar(D, L.index, k);
    crypto::secret_key x;
    sc_add(reinterpret_cast<unsigned char*>(&x), reinterpret_cast<const unsigned char*>(&k),
           reinterpret_cast<const unsigned char*>(&f.spend));
    crypto::key_image I;
    crypto::generate_key_image(P, x, I);

    rct::ecdhTuple e = {};
    std::memcpy(e.amount.bytes, L.encrypted_amount.bytes.data(), 8);
    rct::key shared;
    std::memcpy(shared.bytes, &k, 32);
    rct::ecdhDecode(e, shared, true);
    const std::uint64_t a = rct::h2d(e.amount);

    MigrationProof::Witness w = {};
    w.output_index = j;
    w.output_secret_key.bytes = pod32(x);
    w.amount = a;
    w.pq_amount_randomness.bytes.resize(32);
    crypto::generate_random_bytes_thread_safe(32, w.pq_amount_randomness.bytes.data());
    w.amount_mask.bytes = pod32(e.mask);
    w.amount_mask_valid = true;
    if (path != MigrationPath::spend_key)
    {
      w.view_secret_key.bytes = pod32(f.view);
      w.tx_key_used = true;
      w.view_secret_key_valid = true;
    }
    if (path == MigrationPath::seed)
    {
      w.key_derivation_scheme = KeyDerivationScheme::wallet2_electrum_hashed;
      w.seed_derived.bytes = f.seed;
      w.spend_secret_key.bytes = pod32(f.spend);
      w.address_secret_key.bytes = pod32(f.spend);
      w.key_derivation_valid = true;
    }

    m.statement = {};
    m.statement.legacy_key_image.bytes = pod32(I);
    m.statement.path = path;
    m.statement.pq_output.owner_commitment.bytes.resize(32);
    crypto::generate_random_bytes_thread_safe(32, m.statement.pq_output.owner_commitment.bytes.data());
    const auto c = pq_poseidon2::amount_commitment_bytes(a, w.pq_amount_randomness.bytes.data());
    m.statement.pq_output.amount_commitment.bytes.assign(c.begin(), c.end());
    return MigrationProof::prove(f.state, m.statement, w, m.proof);
  }

  // the bytes a migration needs on the wire for its path: statement + the witness fields the path checks
  std::size_t wire_size(MigrationPath path)
  {
    std::size_t statement = 32 + 32 + 32 + 1;          // I, pq owner commitment, pq amount commitment, path
    std::size_t witness = 8 + 32 + 8 + 32 + 32;        // j, x, a, pq randomness, z
    if (path != MigrationPath::spend_key)
      witness += 32 + 1;                                // sk_view, which tx key
    if (path == MigrationPath::seed)
      witness += 1 + 32 + 32 + 4 + 4 + 32;              // scheme, seed bytes, sk_spend, major, minor, s
    return statement + witness;
  }

  void row(const std::string& name, double create, double verify, const std::string& size)
  {
    std::cout << std::left << std::setw(46) << name << std::right << std::fixed << std::setprecision(3)
              << std::setw(12) << create << std::setw(12) << verify << std::setw(14) << size << "\n";
  }
}

int main(int argc, char** argv)
{
  const int runs = argc > 1 ? std::max(1, std::atoi(argv[1])) : 200;
  hw::device& hwdev = hw::get_device("default");

  std::cout << "median of " << runs << " runs, one thread, milliseconds\n\n";
  std::cout << std::left << std::setw(46) << "" << std::right << std::setw(12) << "create" << std::setw(12)
            << "verify" << std::setw(14) << "size" << "\n";

  // standard: 1 input -> 2 outputs, CLSAG ring 16, Bulletproof+
  {
    const rct::RCTConfig config{rct::RangeProofPaddedBulletproof, 4};
    rct::ctkeyV in_sk(1), in_pk(1);
    const std::uint64_t in_amount = 1000000000000;
    in_sk[0].dest = rct::skGen();
    in_pk[0].dest = rct::scalarmultBase(in_sk[0].dest);
    in_sk[0].mask = rct::skGen();
    in_pk[0].mask = rct::commit(in_amount, in_sk[0].mask);
    const rct::keyV destinations = {rct::pkGen(), rct::pkGen()};
    const rct::keyV amount_keys = {rct::skGen(), rct::skGen()};
    const std::vector<rct::xmr_amount> in_amounts = {in_amount};
    const std::vector<rct::xmr_amount> out_amounts = {600000000000, 399990000000};
    const rct::key message = rct::skGen();

    rct::rctSig sig;
    const double create = median_ms(runs, [&] {
      sig = rct::genRctSimple(message, in_sk, in_pk, destinations, in_amounts, out_amounts, amount_keys, 10000000,
                              15, config, hwdev);
    });
    bool ok = true;
    const double verify = median_ms(runs, [&] {
      ok = ok && rct::verRctSemanticsSimple(sig) && rct::verRctNonSemanticsSimple(sig);
    });
    if (!ok)
    {
      std::cerr << "standard signature did not verify\n";
      return 1;
    }
    row("standard tx 1 in -> 2 out (CLSAG16 + BP+)", create, verify, "1507 B *");
  }

  const struct { MigrationPath path; const char* name; bool seed; } paths[] = {
    {MigrationPath::spend_key, "PQ migration, path 1 (spend key)", false},
    {MigrationPath::spend_key_and_view_key, "PQ migration, path 2 (spend + view key)", false},
    {MigrationPath::seed, "PQ migration, path 3 (seed)", true},
  };
  for (const auto& p : paths)
  {
    const legacy_fixture f = make_fixture(p.seed);
    migration m;
    bool ok = true;
    const double create = median_ms(runs, [&] { ok = ok && make_migration(f, p.path, m); });
    const double verify = median_ms(runs, [&] {
      ok = ok && MigrationProof::verify(f.state, m.statement, m.proof);
    });
    if (!ok)
    {
      std::cerr << p.name << ": did not prove or verify\n";
      return 1;
    }
    // a verifier that accepts anything would also be fast: tampered migrations must be refused
    int refused = 0, tampered = 0;
    auto expect_refused = [&](const migration& bad) {
      ++tampered;
      if (!MigrationProof::verify(f.state, bad.statement, bad.proof))
        ++refused;
    };
    { migration bad = m; bad.proof.witness.amount += 1; expect_refused(bad); }
    { migration bad = m; bad.proof.witness.output_secret_key.bytes[0] ^= 1; expect_refused(bad); }
    { migration bad = m; bad.statement.legacy_key_image.bytes[0] ^= 1; expect_refused(bad); }
    { migration bad = m; bad.statement.pq_output.amount_commitment.bytes[0] ^= 1; expect_refused(bad); }
    { migration bad = m; bad.proof.witness.output_index -= 1; expect_refused(bad); }
    { migration bad = m; bad.proof.witness.pq_amount_randomness.bytes[0] ^= 1; expect_refused(bad); }
    if (p.path != MigrationPath::spend_key)
    {
      migration bad = m; bad.proof.witness.view_secret_key.bytes[0] ^= 1; expect_refused(bad);
    }
    if (p.path == MigrationPath::seed)
    {
      { migration bad = m; bad.proof.witness.seed_derived.bytes[0] ^= 1; expect_refused(bad); }
      { migration bad = m; bad.proof.witness.spend_secret_key.bytes[0] ^= 1; expect_refused(bad); }
    }
    if (refused != tampered)
    {
      std::cerr << p.name << ": only " << refused << " of " << tampered << " tampered migrations refused\n";
      return 1;
    }
    row(p.name, create, verify, std::to_string(wire_size(p.path)) + " B");
    std::cout << "    tampered migrations refused: " << refused << "/" << tampered << "\n";
  }

  // scanning: what a wallet does today for a 2-output tx that is not its own (one derivation, two view tags)
  {
    crypto::public_key tx_pub;
    crypto::secret_key tx_sec, view;
    crypto::generate_keys(tx_pub, tx_sec);
    view = rct::rct2sk(rct::skGen());
    std::size_t mine = 0;
    const double scan = median_ms(runs * 10, [&] {
      crypto::key_derivation D;
      crypto::generate_key_derivation(tx_pub, view, D);
      for (std::size_t i = 0; i < 2; ++i)
      {
        crypto::view_tag tag;
        crypto::derive_view_tag(D, i, tag);
        mine += tag.data == 0;
      }
    });
    std::cout << "scan a 2-output tx that is not ours (derivation + 2 view tags): " << std::fixed
              << std::setprecision(1) << scan * 1000.0 << " us" << (mine > runs * 100 ? " " : "") << "\n";
  }

  std::cout << "\n* measured on regtest: the full serialized 1 in -> 2 out tx (prefix + RingCT), not computed here.\n"
               "PQ sizes: statement + the witness fields the path checks. The PQ proof is the witness in the clear,\n"
               "so these PQ numbers are not those of a real post-quantum proof.\n";
  return 0;
}
