// The rules of the turnstile on the state machine alone: no chain, and a proof check that takes every proof, because
// these rules have to hold even when every proof is accepted.
#include <cstdio>
#include <cstdlib>

#include "blake2s.h"
#include "pq_hf16.hpp"

using namespace PQHF16;

namespace
{
  struct ledger
  {
    LegacyState legacy;
    MigrationState migration;
    PQState pq;
  };

  void check(bool ok, const char* what)
  {
    std::printf("%s: %s\n", ok ? "ok" : "FAIL", what);
    if (!ok)
      std::exit(1);
  }

  bool any_proof(const MigrationProof::Statement&, const std::vector<std::uint8_t>&) { return true; }

  // a migration of legacy output number `id`
  MigrationTransaction migration(std::uint8_t id, MigrationPath path, std::uint64_t amount)
  {
    MigrationTransaction t = {};
    t.type = MigrationTransactionType::legacy_output;
    MigrationLegacyOutputTransaction& m = t.legacy_output;
    m.legacy_key_image.bytes.fill(id);
    m.path = path;
    m.amount = amount;
    m.amount_randomness.bytes.assign(32, id);
    const auto c = pq_blake2s::amount_commitment_bytes(amount, m.amount_randomness.bytes.data());
    m.pq_output.owner_commitment.bytes.assign(32, path == MigrationPath::seed ? 1 : 2);
    m.pq_output.amount_commitment.bytes.assign(c.begin(), c.end());
    m.proof.zk_proof.assign(1, id);
    return t;
  }

  MigrationTransaction time_update(std::uint64_t time)
  {
    MigrationTransaction t = {};
    t.type = MigrationTransactionType::time_update;
    t.time_update.time = time;
    return t;
  }

  bool apply(ledger& l, const MigrationTransaction& t)
  {
    return apply_migration_transactions(l.legacy, l.migration, l.pq, {t});
  }

  MigrationStatusType status(const ledger& l, std::uint8_t id)
  {
    LegacyKeyImage k;
    k.bytes.fill(id);
    return migration_status(l.legacy, l.migration, k).type;
  }

  bool counts(const ledger& l, std::uint64_t migrated, std::uint64_t waiting)
  {
    return migrated_total(l.migration) == migrated && waiting_total(l.migration) == waiting
        && l.migration.migrated_amounts.size() == l.migration.migrated_key_images.size()
        && l.pq.outputs.size() == l.migration.migrated_amounts.size();
  }
}

int main()
{
  MigrationProof::zk_verify_hook = &any_proof;
  MigrationConfig::delay = 100;
  const MigrationPath seed = MigrationPath::seed, keys = MigrationPath::spend_key;
  const MigrationStatusType waiting = MigrationStatusType::waiting, migrated = MigrationStatusType::migrated;

  {
    ledger l = {};
    l.legacy.supply = 1000;
    MigrationTransaction t = migration(1, seed, 600);
    t.legacy_output.amount = 599;
    check(!apply(l, t), "an amount that is not the one in the commitment is refused");
    t = migration(1, seed, 600);
    t.legacy_output.amount_randomness.bytes[0] ^= 1;
    check(!apply(l, t), "a wrong randomness is refused");
    t.legacy_output.amount_randomness.bytes.clear();
    check(!apply(l, t), "a migration that does not show its amount is refused");
    check(counts(l, 0, 0), "nothing is counted for them");

    check(apply(l, migration(1, seed, 600)) && counts(l, 600, 0), "a migration with a seed is counted");
    check(!apply(l, migration(2, seed, 401)) && counts(l, 600, 0), "one atomic unit over the supply is refused");
    check(apply(l, migration(2, seed, 400)) && counts(l, 1000, 0), "exactly the supply is accepted");
    check(!apply(l, migration(3, seed, 1)), "nothing more comes through after that");
    l.legacy.supply += 5;
    check(apply(l, migration(3, seed, 5)), "until new blocks make more coins");
    check(rollback_migration_transactions(l.migration, l.pq, 1) && counts(l, 600, 0), "a rollback takes the amounts back");
  }

  {
    ledger l = {};
    l.legacy.supply = 1000;
    check(apply(l, time_update(10)), "time starts");
    check(apply(l, migration(1, keys, 700)) && counts(l, 0, 700), "a migration by keys waits, and is counted as waiting");
    check(!apply(l, migration(2, keys, 301)), "migrations by keys leave room for the ones that wait");
    check(apply(l, migration(3, keys, 300)) && counts(l, 0, 1000), "up to the supply");
    check(apply(l, migration(4, seed, 500)) && counts(l, 500, 1000), "waiting claims do not keep a seed owner out");
    check(apply(l, time_update(111)), "the wait ends");
    check(status(l, 1) == waiting && status(l, 3) == migrated && counts(l, 800, 700),
          "a claim that no longer fits under the supply gets no output; one that fits does");
    l.legacy.supply = 1500;
    check(apply(l, time_update(112)) && status(l, 1) == migrated && counts(l, 1500, 0), "it gets its output once it fits");
  }

  {
    ledger l = {};
    l.legacy.supply = 1000;
    check(apply(l, time_update(10)) && apply(l, migration(1, keys, 900)), "a false claim to 900 waits");
    check(apply(l, migration(1, seed, 40)) && counts(l, 40, 0), "the owner's seed replaces it, with the real amount");
    check(apply(l, time_update(500)) && counts(l, 40, 0), "the replaced claim never gets an output");
  }

  {
    ledger l = {};
    const std::uint64_t most = ~std::uint64_t(0);
    l.legacy.supply = Coins(most) + 10;
    check(apply(l, migration(1, seed, most)) && !apply(l, migration(2, seed, 11)) && apply(l, migration(2, seed, 10)),
          "the count goes past 2^64 without wrapping");
  }

  {
    const std::uint64_t cent = 10000000000ull;
    bool good = true, bad = false;
    for (std::uint64_t unit = cent; unit <= 1000000 * cent; unit *= 10)
    {
      good = good && is_round_amount(unit) && (unit == 1000000 * cent || (is_round_amount(2 * unit) && is_round_amount(5 * unit)));
      for (const std::uint64_t n : {3, 4, 6, 7, 8, 9, 11, 12, 15, 25})
        bad = bad || is_round_amount(n * unit);
      bad = bad || is_round_amount(unit + 1) || is_round_amount(unit - 1);
    }
    check(good, "round amounts: 1, 2 and 5 times a power of ten, from 0.01 to 10,000 XMR");
    for (const std::uint64_t n : {std::uint64_t(0), std::uint64_t(1), cent / 10, cent / 2, 2000000 * cent, 5000000 * cent, 10000000 * cent, ~std::uint64_t(0)})
      bad = bad || is_round_amount(n);
    check(!bad, "no other amount is round");
  }

  std::printf("all turnstile tests passed\n");
  return 0;
}
