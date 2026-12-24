// Post-quantum migration of legacy outputs, for regtest only.
//
// Migrations come as STARK proofs (pq_submit_migration) or, on an offline node without --pq-require-zk, as the witness
// in the clear (pq_migrate), whose secrets are then kept in the data directory. Never use real keys. PQ transfers spend
// the new outputs with STARK proofs (pq_submit_transfer).
//
// What a proof does is an item. It first waits in the pool of every node (pq_items.h), then a block lists its ID, and
// every node applies the items of the chain's blocks, in order, with the state machine of pq_hf16.hpp. So all nodes on
// one chain have the same state, and a block that goes takes the effect of its items with it.
#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "crypto/hash.h"
#include "cryptonote_core/pq_items.h"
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
    // only build the witness JSON for pq-prove; nothing goes to the pool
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
    // the item it is in now, if it was accepted
    std::string id;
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
    std::uint64_t fee;
    std::string pq_root;
    std::uint64_t verify_ms;
    std::string id;
  };

  // what pq-verify proved for a migration proof (OK) or a batch (OKB)
  struct proved_migration
  {
    std::array<std::uint8_t, 32> root;
    std::vector<PQHF16::MigrationProof::Statement> statements;
    bool batch;
    pq32 notes_hash;
  };

  // one statement that an item's proof makes, with what goes along with it
  struct section
  {
    // what pq-verify says, without its timing: the same text on every node
    std::string line;
    std::vector<std::vector<std::uint8_t>> notes;
    // for a migration
    std::vector<shown_amount> amounts;

    // the line, read
    bool is_transfer;
    proved_migration migration;
    proved_transfer transfer;
  };

  struct item
  {
    // a migration's witness in place of a proof: it never leaves this node
    bool clear;
    // one proof over many (pq-aggregate): a section for each
    bool aggregate;
    std::vector<section> sections;

    std::array<std::uint8_t, 32> proof_hash;
    // as nodes send it: body and proof
    std::uint64_t bytes;
    // when it came, in microseconds: the order of the pool
    std::uint64_t received;
    // some block lists it, so it stays even if it cannot get into the chain as it is
    bool keep;
    // the bundle whose block proof took the place of its own proof; zeros if none did
    std::array<std::uint8_t, 32> cover;
    PQHF16::MigrationTransaction clear_migration;
  };

  // the state after a block, as far as needed to go back to it
  struct block_mark
  {
    crypto::hash id;
    std::uint64_t outputs;
    std::uint64_t used_key_images;
    PQHF16::Coins supply;
    // the Merkle tree of legacy outputs: its root, and the left siblings on the way up
    std::array<std::uint8_t, 32> root;
    std::vector<std::array<std::uint8_t, 32>> branch;
    std::uint64_t migration_merges;
    std::uint64_t pq_merges;
    std::vector<crypto::hash> items;
  };

  struct pool_entry
  {
    std::string id;
    // migration, transfer or aggregate
    std::string kind;
    std::uint64_t bytes;
    std::uint64_t received;
    std::vector<std::string> key_images;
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
    // --pq-round-amounts
    bool round_amounts;
    std::string legacy_root;
    std::uint64_t zk_migrations;
    std::uint64_t pq_merges;
    std::uint64_t pq_used_key_images;
    std::uint64_t pq_transfers;
    std::string pq_root;
    // transfers whose own proof was dropped for a block proof, and the size of all items on disk
    std::uint64_t pq_covered;
    std::uint64_t store_bytes;
    // items in the chain, and those that wait for a block
    std::uint64_t block_items;
    std::uint64_t pool_items;
  };

  // pq_submit_cover: a block proof for transfers in the chain
  struct cover_result
  {
    std::uint64_t covered;
    // the block proof and the transfers without their own, as nodes send it
    std::uint64_t bundle_bytes;
    std::uint64_t store_bytes_before;
    std::uint64_t store_bytes_after;
    std::uint64_t verify_ms;
  };

  class manager : public pq_items::handler
  {
  public:
    // block_bytes: how big the items of one block may be together; the same on every node
    manager(cryptonote::core& core, const std::string& data_dir, std::uint64_t delay, const std::string& verifier,
            bool require_zk, std::uint64_t block_bytes);
    ~manager();

    // the submit calls put an item in the pool and tell the other nodes. All of it is accepted, or none.

    bool migrate(const migrate_request& request, std::vector<migrate_item>& items, std::string& error);
    // a STARK proof made by pq-prove or pq-wallet; the statements come from its public values. A batch proof covers
    // several migrations and commits to the hash of their notes (one per migration, in order); a single migration
    // proof takes at most one note, which it does not bind. Every migration shows its amount, in order.
    bool submit(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                const std::vector<shown_amount>& amounts, std::vector<migrate_item>& items, std::string& error);
    // a PQ transfer: its STARK proof and the encrypted note of each new output
    bool submit_transfer(const std::vector<std::uint8_t>& proof, const std::vector<std::vector<std::uint8_t>>& notes,
                         transfer_result& result, std::string& error);
    // one proof that checks many (pq-aggregate): for each proof inside, its notes and, for migrations, its amounts
    bool submit_aggregate(const std::vector<std::uint8_t>& proof,
                          const std::vector<std::vector<std::vector<std::uint8_t>>>& notes,
                          const std::vector<std::vector<shown_amount>>& amounts,
                          std::vector<aggregate_item>& items, std::uint64_t& verify_ms, std::string& error);
    // a block proof (pq-block-aggregate) for transfers in the chain: each of them must match a transfer there exactly.
    // Their own proofs are then dropped here, and the other nodes get the bundle
    bool submit_cover(const std::vector<std::uint8_t>& proof, cover_result& result, std::string& error);
    bool get_outputs(std::uint64_t start, std::uint64_t count, std::vector<pq_output_entry>& outputs,
                     std::uint64_t& total, std::string& error);
    // spent in the chain, or by a transfer in the pool
    bool key_images_spent(const std::vector<std::string>& key_images, std::vector<bool>& spent, std::string& error);
    bool status(const std::vector<std::string>& key_images, std::vector<status_item>& items, std::string& error);
    bool get_pool(std::vector<pool_entry>& entries, std::string& error);
    bool get_block_items(std::uint64_t height, std::vector<std::string>& ids, std::string& error);
    bool get_info(info& result, std::string& error);

    // pq_items::handler
    void follow_chain() override;
    std::vector<crypto::hash> missing(const cryptonote::block& b) override;
    bool check_block(const cryptonote::block& b, const crypto::hash& id,
                     const std::vector<std::pair<cryptonote::transaction, cryptonote::blobdata>>& txs,
                     std::string& reason) override;
    std::vector<crypto::hash> pick(const std::vector<crypto::key_image>& spent) override;
    std::uint64_t cookie() const override { return m_cookie; }
    std::vector<crypto::hash> pool() override;
    std::vector<crypto::hash> returned() override;
    bool ask_again() override;
    bool settled(const crypto::hash& id) override;
    bool get(const crypto::hash& id, std::string& blob, crypto::hash& bundle) override;
    std::vector<crypto::hash> ids_of(const std::string& blob) const override;
    pq_items::taken add(const std::string& blob, bool for_block, std::string& reason) override;

  private:
    class chain_guard;

    // the items on disk, and the state as of the chain's top; the lock of the chain is held
    bool prepare(std::string& error);
    bool load_items(std::string& error);
    bool catch_up(std::string& error);

    // a block on top of the state; if any of it is refused the state stays as it was
    bool add_block(const cryptonote::block& b, const crypto::hash& id,
                   const std::vector<const cryptonote::transaction*>& txs, std::string& reason);
    // back to this many blocks
    void undo_blocks(std::uint64_t height);
    // back to the state after the last block of m_blocks
    void rewind();
    void undo_merges(std::uint64_t migration_merges, std::uint64_t pq_merges);

    // on top of the state as it is: a reason for every migration and transfer in the item, empty where there is none.
    // If any is refused the state stays as it was. for_pool: also refuse what a legacy spend in the pool contradicts
    bool apply_item(const crypto::hash& id, const item& it, bool for_pool, std::vector<std::string>& reasons);
    // these two: why not, or empty
    std::string apply_migration(const PQHF16::MigrationTransaction& t, bool for_pool);
    std::string apply_transfer(const crypto::hash& id, const section& s);

    // the pool: the items that wait for a block, in the order they came, without those that do not fit
    void refresh_pool();
    // whether an item fits on top of the pool; reasons as for apply_item
    bool fits_pool(const crypto::hash& id, const item& it, std::vector<std::string>& reasons);
    // an item whose proof was checked, into the pool and onto the disk
    pq_items::taken take(const crypto::hash& id, item it, const std::vector<std::uint8_t>& proof, bool for_block,
                         std::vector<std::string>& reasons, std::string& error);
    // a bundle from another node
    pq_items::taken add_bundle(const std::string& blob, bool for_block, std::string& reason);
    // whether this node has a use for a bundle: a proof to drop, or an item it lacks
    bool wants_bundle(const std::vector<std::pair<crypto::hash, item>>& items, bool for_block,
                      std::vector<std::string>& reasons);
    // a bundle whose proof was checked, onto the disk; the own proofs of its items in the chain go. news: it took the
    // place of such a proof, or an item of it waits in the pool now
    bool take_bundle(const std::string& blob, const std::vector<std::pair<crypto::hash, item>>& items, bool for_block,
                     bool& news, std::string& error);
    // block proofs of payments that are all gone from the disk
    void drop_unused_covers();
    // take, then tell the other nodes; reasons is all empty if the item was accepted. id: its ID, hex
    bool enter(item& it, const std::vector<std::uint8_t>& proof, std::vector<std::string>& reasons, std::string& id,
               std::string& error);

    // for_now: until the next block; so it is also for a root that this node does not know yet
    void refuse(const crypto::hash& id, const std::vector<std::string>& reasons, bool for_now = false);
    // after a block came or went
    void chain_changed();

    std::string item_path(const crypto::hash& id, const char* extension) const;
    bool save_item(const crypto::hash& id, const item& it) const;
    std::uint64_t store_bytes() const;

    void refresh_frozen();
    // the Merkle tree of PQ outputs, brought in line with the state
    void refresh_pq_tree();
    // pq-verify's lines: one for a proof, or one per proof inside an aggregate (aggregate true). wrong: the proof was
    // checked and refused, as opposed to not checked
    bool run_verifier_lines(const std::vector<std::uint8_t>& proof, std::vector<std::string>& lines, bool& aggregate,
                            std::uint64_t& ms, std::string& error, bool* wrong = nullptr);
    // whether a migration on this path comes too late (--pq-keys-close-height)
    bool keys_closed(PQHF16::MigrationPath path, std::string& reason) const;
    // whether this amount may not migrate (--pq-round-amounts)
    bool not_round(std::uint64_t amount, std::string& reason) const;
    bool spend_in_pool(const PQHF16::LegacyKeyImage& key_image) const;
    // why the state refused a migration
    std::string refusal(const PQHF16::MigrationLegacyOutputTransaction& t, PQHF16::MigrationStatusType before) const;
    std::vector<std::array<std::uint8_t, 32>> merkle_path(std::uint64_t index) const;
    static bool transfer_hook(const PQHF16::PQState& state, const PQHF16::PQTransferTransaction& transfer);
    static bool zk_hook(const PQHF16::MigrationProof::Statement& statement, const std::vector<std::uint8_t>& proof);

    cryptonote::core& m_core;
    std::string m_data_dir;
    std::string m_items_dir;
    std::string m_verifier;
    bool m_require_zk;
    std::uint64_t m_block_bytes;

    // always taken last: after the locks of the transaction pool and the chain, where those are needed
    std::recursive_mutex m_lock;
    // one pq-verify at a time
    std::mutex m_verify_lock;

    bool m_loaded;
    std::unordered_map<crypto::hash, item> m_items;
    // the bundles on disk. All items of a bundle are in m_items, and stay there
    std::set<std::array<std::uint8_t, 32>> m_covers;
    // the item being applied: what the merge hooks take as proved
    const item* m_applying;

    // the blocks of the chain that the state holds, and the block of each item in them
    std::vector<block_mark> m_blocks;
    std::unordered_map<crypto::hash, std::uint64_t> m_mined;

    PQHF16::LegacyState m_legacy_state;
    std::uint64_t m_legacy_height;
    // the Merkle tree of legacy outputs: leaves in chain order, and the root after every block, with its height
    std::vector<std::array<std::uint8_t, 32>> m_leaves;
    std::map<std::array<std::uint8_t, 32>, std::uint64_t> m_known_roots;
    std::array<std::uint8_t, 32> m_root;

    PQHF16::MigrationState m_migration_state;
    PQHF16::PQState m_pq_state;
    // the Merkle tree of PQ outputs: leaves, and each root with the output count it first had
    std::vector<pq32> m_pq_leaves;
    std::map<pq32, std::uint64_t> m_pq_roots;
    bool m_frozen_changed;

    // the items that wait and fit, what they migrate (by key image) and what they spend
    std::vector<crypto::hash> m_pool;
    std::map<std::array<std::uint8_t, 32>, status_item> m_pool_migrations;
    std::set<pq32> m_pool_spends;
    bool m_pool_changed;
    std::atomic<std::uint64_t> m_cookie;
    std::vector<crypto::hash> m_returned;
    // refused, so nobody is asked for them again; true: only until the next block
    std::unordered_map<crypto::hash, bool> m_refused;
    bool m_ask_again;
  };
}
