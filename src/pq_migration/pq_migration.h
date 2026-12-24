// Post-quantum migration of legacy outputs, for regtest only.
//
// The legacy state is rebuilt from the daemon's own chain. Migrations are merged by the state machine of
// pq_hf16.hpp. Migrations come as STARK proofs (pq_submit_migration) or, without --pq-require-zk, as the witness in
// the clear (pq_migrate), whose secrets are then kept in the log file in the data directory. Never use real keys.
// PQ transfers spend the new outputs with STARK proofs (pq_submit_transfer).
#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "pq_hf16.hpp"

namespace cryptonote { class core; }

namespace pq_migration
{
  // a PQ value: a BLAKE2s digest, 32 bytes (pq-zk/relation/src/blake2s.rs)
  typedef std::array<std::uint8_t, 32> pq32;

  // the turnstile: the amount of a migrated output, and the randomness that opens its new commitment to it
  struct shown_amount
  {
    std::uint64_t amount;
    pq32 randomness;
  };

  struct migrate_request
  {
    PQHF16::MigrationPath path;
    // path seed: the 25 words of a wallet2_electrum_hashed seed, or seed_derived (hex) with its scheme and the keys
    std::string seed;
    std::string seed_derived;
    std::string scheme;
    // the wallet's secret keys, 64 hex characters each (for the seed path: only with seed_derived)
    std::string spend_secret_key;
    std::string view_secret_key;
    // only these key images, hex; empty means every owned output that can migrate
    std::vector<std::string> key_images;
    std::uint32_t subaddress_major_max;
    std::uint32_t subaddress_minor_max;
    // hex bytes to use as the owner commitment of every new output; empty means 32 random bytes each
    std::string pq_owner_commitment;
    // only build the witness JSON for pq-prove; merge nothing
    bool build_only;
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
    // build_only: the input of pq-prove
    std::string witness_json;
    std::string legacy_root;
    // pq_submit_migration: how long pq-verify took
    std::uint64_t verify_ms;
  };

  // a PQ transfer as its STARK proof states it
  struct proved_transfer
  {
    pq32 pq_root;
    std::uint64_t fee;
    pq32 notes_hash;
    std::vector<pq32> key_images;
    // owner commitment, amount commitment
    std::vector<std::pair<pq32, pq32>> outputs;
  };

  struct transfer_result
  {
    bool accepted;
    std::string reason;
    std::vector<std::string> key_images;
    std::vector<std::uint64_t> output_indices;
    std::uint64_t fee;
    std::string pq_root;
    std::uint64_t verify_ms;
  };

  // what pq-verify proved for a migration proof (OK) or a batch (OKB)
  struct proved_migration
  {
    std::array<std::uint8_t, 32> root;
    std::vector<PQHF16::MigrationProof::Statement> statements;
    bool batch;
    pq32 notes_hash;
  };

  // one proof inside an aggregate: a transfer, or a migration proof with its migrations
  struct aggregate_item
  {
    bool is_transfer;
    std::vector<migrate_item> migrations;
    transfer_result transfer;
  };

  struct pq_output_entry
  {
    std::uint64_t index;
    std::string owner_commitment;
    std::string amount_commitment;
    std::string note;
    // legacy_mint or transfer
    std::string origin;
    // for an output of a transfer: the transfer's key images, in order, as one hex string
    std::string input_key_images;
  };

  struct status_item
  {
    std::string key_image;
    std::string status;
    std::uint64_t waiting_time_left;
    std::uint64_t amount;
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
    // the turnstile, in atomic units: all coins ever made, those migrated, those of migrations that wait. Decimal,
    // because they can pass 64 bits
    std::string supply;
    std::string migrated_amount;
    std::string waiting_amount;
    // --pq-keys-close-height, and whether the chain is there
    std::uint64_t keys_close_height;
    bool keys_closed;
    std::string legacy_root;
    std::uint64_t zk_migrations;
    std::uint64_t pq_merges;
    std::uint64_t pq_used_key_images;
    std::uint64_t pq_transfers;
    std::string pq_root;
    // transfers whose own proof was dropped for a block proof, and the size of the log on disk
    std::uint64_t pq_covered;
    std::uint64_t log_bytes;
  };

  // pq_submit_cover: a block proof for transfers already in the PQ state
  struct cover_result
  {
    std::uint64_t covered;
    std::uint64_t log_bytes_before;
    std::uint64_t log_bytes_after;
    std::uint64_t verify_ms;
  };

  class manager
  {
  public:
    manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay, const std::string& verifier,
            bool require_zk);
    ~manager();

    bool migrate(const migrate_request& request, std::vector<migrate_item>& items, std::string& error);
    // a STARK proof made by pq-prove or pq-wallet; the statements come from its public values. A batch proof covers
    // several migrations and commits to the hash of their notes (one per migration, in order); a single migration
    // proof takes at most one note, which it does not bind. Every migration shows its amount, in order.
    bool submit(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                const std::vector<shown_amount>& amounts, std::vector<migrate_item>& items, std::string& error);
    // a PQ transfer: its STARK proof and the encrypted note of each new output
    bool submit_transfer(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                         transfer_result& result, std::string& error);
    // one proof that checks many (pq-aggregate): each proof inside is taken as if it came alone, with its notes and,
    // for migrations, its amounts
    bool submit_aggregate(const std::vector<std::uint8_t>& proof,
                          const std::vector<std::vector<std::vector<std::uint8_t>>>& notes,
                          const std::vector<std::vector<shown_amount>>& amounts,
                          std::vector<aggregate_item>& items, std::uint64_t& verify_ms, std::string& error);
    // a block proof (pq-block-aggregate) for transfers already in the PQ state: each of them must match a transfer
    // there exactly; their own proofs are then dropped, and the block proof is checked in their place from now on
    bool submit_cover(const std::vector<std::uint8_t>& proof, cover_result& result, std::string& error);
    bool get_outputs(std::uint64_t start, std::uint64_t count, std::vector<pq_output_entry>& outputs,
                     std::uint64_t& total, std::string& error);
    bool key_images_spent(const std::vector<std::string>& key_images, std::vector<bool>& spent, std::string& error);
    // by_pq_merge false: undo migration merge merge_id and every later one (and the PQ merges after it);
    // true: undo PQ merge merge_id and every later one, and the migration merges whose legacy mints go with them
    bool rollback(bool by_pq_merge, std::uint64_t merge_id, std::string& error);
    bool status(const std::vector<std::string>& key_images, std::vector<status_item>& items, std::string& error);
    bool time_update(std::uint64_t time, std::string& error);
    bool get_info(info& result, std::string& error);

  private:
    bool prepare(std::string& error);
    bool refresh_legacy_state(std::string& error);
    bool load_log(std::string& error);
    bool apply(const std::vector<PQHF16::MigrationTransaction>& transactions, bool write_log);
    bool apply_pq(const std::vector<PQHF16::PQTransaction>& transactions, bool write_log);
    bool apply_rollback(bool by_pq_merge, std::uint64_t merge_id, bool write_log);
    void write_log_record(std::uint8_t kind, const std::string& payload);
    // the log again, block proofs first, with each covered transfer's proof replaced by a reference to its block
    // proof (by the first key image of the transfer); written next to it, then renamed over it
    bool rewrite_log(const std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>>& refs, std::string& error);
    void refresh_frozen();
    // the Merkle tree of PQ outputs, brought in line with these outputs (a prefix-extension of the last call, or rebuilt)
    void refresh_pq_tree(const std::vector<PQHF16::PQOwnedOutput>& outputs);
    // pq-verify's lines: one for a proof, or one per proof inside an aggregate (aggregate true)
    bool run_verifier_lines(const std::vector<std::uint8_t>& proof, std::vector<std::string>& lines, bool& aggregate,
                            std::uint64_t& ms, std::string& error);
    static bool parse_migration_line(const std::string& line, proved_migration& proved);
    static bool parse_transfer_line(const std::string& line, proved_transfer& proved);
    // for the merge hooks: run pq-verify on a proof not seen yet, and keep what it proved
    bool verify_proof(const std::vector<std::uint8_t>& proof, const std::array<std::uint8_t, 32>& id,
                      std::vector<PQHF16::MigrationProof::Statement>& statements,
                      std::vector<proved_transfer>& transfers);
    // the parts of submit and submit_transfer after pq-verify; the lock is held
    bool submit_verified(const std::vector<std::uint8_t>& proof, const proved_migration& proved,
                         const std::vector<std::vector<std::uint8_t>>& notes,
                         const std::vector<shown_amount>& amounts, std::uint64_t ms,
                         std::vector<migrate_item>& items, std::string& error);
    // whether a migration on this path comes too late (--pq-keys-close-height)
    bool keys_closed(PQHF16::MigrationPath path, std::string& reason) const;
    bool spend_in_pool(const PQHF16::LegacyKeyImage& key_image) const;
    // why the state refused a migration
    std::string refusal(const PQHF16::MigrationLegacyOutputTransaction& t, PQHF16::MigrationStatusType before) const;
    void submit_verified_transfer(const std::vector<std::uint8_t>& proof, const proved_transfer& proved,
                                  const std::vector<std::vector<std::uint8_t>>& notes, std::uint64_t ms,
                                  transfer_result& result);
    bool run_transfer_verifier(const std::vector<std::uint8_t>& proof, proved_transfer& proved, std::uint64_t& ms,
                               std::string& error);
    static bool transfer_hook(const PQHF16::PQState& state, const PQHF16::PQTransferTransaction& transfer);
    void chain_time_update();
    std::vector<std::array<std::uint8_t, 32>> merkle_path(std::uint64_t index) const;
    // a migration proof (OK) or a batch of migrations (OKB, with its notes hash)
    bool run_verifier(const std::vector<std::uint8_t>& proof, std::array<std::uint8_t, 32>& root,
                      std::vector<PQHF16::MigrationProof::Statement>& statements, bool& batch,
                      pq32& notes_hash, std::uint64_t& ms, std::string& error);
    static bool zk_hook(const PQHF16::MigrationProof::Statement& statement, const std::vector<std::uint8_t>& proof);

    cryptonote::core& m_core;
    std::string m_log_path;
    std::mutex m_lock;
    bool m_loaded;

    PQHF16::LegacyState m_legacy_state;
    std::uint64_t m_legacy_height;
    std::string m_legacy_top;
    std::uint64_t m_top_timestamp;

    // the Merkle tree of legacy outputs: leaves in chain order, and the root after every block
    std::vector<std::array<std::uint8_t, 32>> m_leaves;
    std::set<std::array<std::uint8_t, 32>> m_known_roots;
    std::array<std::uint8_t, 32> m_root;

    std::string m_data_dir;
    std::string m_verifier;
    bool m_require_zk;
    // proofs pq-verify accepted, by Keccak of the proof bytes, so a merge does not run it twice
    std::map<std::array<std::uint8_t, 32>, std::vector<PQHF16::MigrationProof::Statement>> m_verified;
    std::uint64_t m_zk_migrations;

    // the Merkle tree of PQ outputs: leaves, and each root with the output count it first had
    std::vector<pq32> m_pq_leaves;
    std::map<pq32, std::uint64_t> m_pq_roots;
    // transfers pq-verify proved, by Keccak of the proof bytes (an aggregate proves several)
    std::map<std::array<std::uint8_t, 32>, std::vector<proved_transfer>> m_verified_transfers;
    // block proofs that replaced transfers' own proofs, by Keccak of the proof bytes
    std::map<std::array<std::uint8_t, 32>, std::vector<std::uint8_t>> m_covers;
    std::uint64_t m_pq_transfers;
    std::uint64_t m_last_verify_ms;

    PQHF16::MigrationState m_migration_state;
    PQHF16::PQState m_pq_state;
  };
}
