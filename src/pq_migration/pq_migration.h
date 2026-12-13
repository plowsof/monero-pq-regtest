// Post-quantum migration of legacy outputs, for regtest only.
//
// The legacy state is rebuilt from the daemon's own chain. Migrations are merged by the state machine of
// pq_hf16.hpp. The proof is still the witness in the clear, so the secrets sent here are kept in the log file in
// the data directory. Never use real keys.
#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "pq_hf16.hpp"

namespace cryptonote { class core; }

namespace pq_migration
{
  struct migrate_request
  {
    PQHF16::MigrationPath path;
    // path seed: the 25 words of a wallet2_electrum_hashed seed
    std::string seed;
    // the other paths: the wallet's secret keys, 64 hex characters each
    std::string spend_secret_key;
    std::string view_secret_key;
    // only these key images, hex; empty means every owned output that can migrate
    std::vector<std::string> key_images;
    std::uint32_t subaddress_major_max;
    std::uint32_t subaddress_minor_max;
    // hex bytes to use as the owner commitment of every new output; empty means 32 random bytes each
    std::string pq_owner_commitment;
  };

  struct migrate_item
  {
    std::string key_image;
    std::uint64_t amount;
    std::uint64_t output_index;
    std::uint32_t subaddress_major;
    std::uint32_t subaddress_minor;
    bool accepted;
    std::string reason;
    std::string pq_owner_commitment;
    std::string pq_amount_commitment;
    std::string pq_amount_randomness;
  };

  struct status_item
  {
    std::string key_image;
    std::string status;
    std::uint64_t waiting_time_left;
    std::string pq_owner_commitment;
    std::string pq_amount_commitment;
  };

  struct info
  {
    std::uint64_t height;
    std::uint64_t legacy_outputs;
    std::uint64_t legacy_used_key_images;
    std::uint64_t merges;
    std::uint64_t migrated;
    std::uint64_t pq_outputs;
    std::uint64_t frozen;
    std::uint64_t time;
    std::uint64_t delay;
  };

  class manager
  {
  public:
    manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay);

    bool migrate(const migrate_request& request, std::vector<migrate_item>& items, std::string& error);
    bool status(const std::vector<std::string>& key_images, std::vector<status_item>& items, std::string& error);
    bool time_update(std::uint64_t time, std::string& error);
    bool get_info(info& result, std::string& error);

  private:
    bool prepare(std::string& error);
    bool refresh_legacy_state(std::string& error);
    bool load_log(std::string& error);
    bool apply(const std::vector<PQHF16::MigrationTransaction>& transactions, bool write_log);
    void chain_time_update();

    cryptonote::core& m_core;
    std::string m_log_path;
    std::mutex m_lock;
    bool m_loaded;

    PQHF16::LegacyState m_legacy_state;
    std::uint64_t m_legacy_height;
    std::string m_legacy_top;
    std::uint64_t m_top_timestamp;

    PQHF16::MigrationState m_migration_state;
    PQHF16::PQState m_pq_state;
  };
}
