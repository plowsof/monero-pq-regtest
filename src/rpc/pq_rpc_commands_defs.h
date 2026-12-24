// RPC commands of the post-quantum migration proof of concept; regtest only, never on a restricted RPC port.
#pragma once

#include "core_rpc_server_commands_defs.h"

namespace cryptonote
{
  struct pq_migration_entry
  {
    std::string key_image;
    uint64_t amount;
    uint64_t output_index;
    uint32_t subaddress_major;
    uint32_t subaddress_minor;
    bool accepted;
    std::string reason;
    std::string pq_owner_commitment;
    std::string pq_amount_commitment;
    std::string pq_amount_randomness;
    std::string witness_json;
    std::string legacy_root;
    uint64_t verify_ms;
    // the item it is in, if it was accepted
    std::string id;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(key_image)
      KV_SERIALIZE(amount)
      KV_SERIALIZE(output_index)
      KV_SERIALIZE(subaddress_major)
      KV_SERIALIZE(subaddress_minor)
      KV_SERIALIZE(accepted)
      KV_SERIALIZE(reason)
      KV_SERIALIZE(pq_owner_commitment)
      KV_SERIALIZE(pq_amount_commitment)
      KV_SERIALIZE(pq_amount_randomness)
      KV_SERIALIZE(witness_json)
      KV_SERIALIZE(legacy_root)
      KV_SERIALIZE(verify_ms)
      KV_SERIALIZE(id)
    END_KV_SERIALIZE_MAP()
  };

  // the amount a migration shows, and the randomness (hex) that opens its new amount commitment
  struct pq_shown_amount
  {
    uint64_t amount;
    std::string randomness;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(amount)
      KV_SERIALIZE(randomness)
    END_KV_SERIALIZE_MAP()
  };

  struct COMMAND_RPC_PQ_MIGRATE
  {
    struct request_t: public rpc_request_base
    {
      std::string path;
      std::string seed;
      std::string seed_derived;
      std::string scheme;
      std::string spend_secret_key;
      std::string view_secret_key;
      std::vector<std::string> key_images;
      uint32_t subaddress_major_max;
      uint32_t subaddress_minor_max;
      std::string pq_owner_commitment;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(path)
        KV_SERIALIZE_OPT(seed, std::string())
        KV_SERIALIZE_OPT(seed_derived, std::string())
        KV_SERIALIZE_OPT(scheme, std::string())
        KV_SERIALIZE_OPT(spend_secret_key, std::string())
        KV_SERIALIZE_OPT(view_secret_key, std::string())
        KV_SERIALIZE_OPT(key_images, std::vector<std::string>())
        KV_SERIALIZE_OPT(subaddress_major_max, (uint32_t)1)
        KV_SERIALIZE_OPT(subaddress_minor_max, (uint32_t)50)
        KV_SERIALIZE_OPT(pq_owner_commitment, std::string())
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<pq_migration_entry> migrations;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(migrations)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct COMMAND_RPC_PQ_SUBMIT_MIGRATION
  {
    struct request_t: public rpc_request_base
    {
      std::string proof;
      std::string note;
      std::vector<std::string> notes;
      std::vector<pq_shown_amount> amounts;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(proof)
        KV_SERIALIZE_OPT(note, std::string())
        KV_SERIALIZE_OPT(notes, std::vector<std::string>())
        KV_SERIALIZE(amounts)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      pq_migration_entry migration;
      std::vector<pq_migration_entry> migrations;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(migration)
        KV_SERIALIZE(migrations)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct pq_migration_status_entry
  {
    std::string key_image;
    std::string status;
    uint64_t waiting_time_left;
    uint64_t amount;
    std::string pq_owner_commitment;
    std::string pq_amount_commitment;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(key_image)
      KV_SERIALIZE(status)
      KV_SERIALIZE(waiting_time_left)
      KV_SERIALIZE(amount)
      KV_SERIALIZE(pq_owner_commitment)
      KV_SERIALIZE(pq_amount_commitment)
    END_KV_SERIALIZE_MAP()
  };

  struct COMMAND_RPC_PQ_MIGRATION_STATUS
  {
    struct request_t: public rpc_request_base
    {
      std::vector<std::string> key_images;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(key_images)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<pq_migration_status_entry> statuses;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(statuses)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct COMMAND_RPC_PQ_MIGRATION_INFO
  {
    struct request_t: public rpc_request_base
    {
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      uint64_t height;
      uint64_t legacy_outputs;
      uint64_t legacy_used_key_images;
      uint64_t merges;
      uint64_t migrated;
      uint64_t pq_outputs;
      uint64_t frozen;
      uint64_t time;
      uint64_t delay;
      std::string supply;
      std::string migrated_amount;
      std::string waiting_amount;
      uint64_t keys_close_height;
      bool keys_closed;
      bool round_amounts;
      std::string legacy_root;
      uint64_t zk_migrations;
      uint64_t pq_merges;
      uint64_t pq_used_key_images;
      uint64_t pq_transfers;
      std::string pq_root;
      uint64_t pq_covered;
      uint64_t store_bytes;
      uint64_t block_items;
      uint64_t pool_items;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(height)
        KV_SERIALIZE(legacy_outputs)
        KV_SERIALIZE(legacy_used_key_images)
        KV_SERIALIZE(merges)
        KV_SERIALIZE(migrated)
        KV_SERIALIZE(pq_outputs)
        KV_SERIALIZE(frozen)
        KV_SERIALIZE(time)
        KV_SERIALIZE(delay)
        KV_SERIALIZE(supply)
        KV_SERIALIZE(migrated_amount)
        KV_SERIALIZE(waiting_amount)
        KV_SERIALIZE(keys_close_height)
        KV_SERIALIZE(keys_closed)
        KV_SERIALIZE(round_amounts)
        KV_SERIALIZE(legacy_root)
        KV_SERIALIZE(zk_migrations)
        KV_SERIALIZE(pq_merges)
        KV_SERIALIZE(pq_used_key_images)
        KV_SERIALIZE(pq_transfers)
        KV_SERIALIZE(pq_root)
        KV_SERIALIZE(pq_covered)
        KV_SERIALIZE(store_bytes)
        KV_SERIALIZE(block_items)
        KV_SERIALIZE(pool_items)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct COMMAND_RPC_PQ_SUBMIT_TRANSFER
  {
    struct request_t: public rpc_request_base
    {
      std::string proof;
      std::vector<std::string> notes;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(proof)
        KV_SERIALIZE(notes)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      bool accepted;
      std::string reason;
      std::vector<std::string> key_images;
      uint64_t fee;
      std::string pq_root;
      uint64_t verify_ms;
      std::string id;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(accepted)
        KV_SERIALIZE(reason)
        KV_SERIALIZE(key_images)
        KV_SERIALIZE(fee)
        KV_SERIALIZE(pq_root)
        KV_SERIALIZE(verify_ms)
        KV_SERIALIZE(id)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct pq_aggregate_request_item
  {
    std::vector<std::string> notes;
    // for a migration proof
    std::vector<pq_shown_amount> amounts;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(notes)
      KV_SERIALIZE(amounts)
    END_KV_SERIALIZE_MAP()
  };

  struct pq_aggregate_result
  {
    std::string kind;
    std::vector<pq_migration_entry> migrations;
    bool accepted;
    std::string reason;
    std::vector<std::string> key_images;
    uint64_t fee;
    std::string id;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(kind)
      KV_SERIALIZE(migrations)
      KV_SERIALIZE(accepted)
      KV_SERIALIZE(reason)
      KV_SERIALIZE(key_images)
      KV_SERIALIZE(fee)
      KV_SERIALIZE(id)
    END_KV_SERIALIZE_MAP()
  };

  // one proof that checks many (pq-aggregate): the notes of each proof inside, in order
  struct COMMAND_RPC_PQ_SUBMIT_AGGREGATE
  {
    struct request_t: public rpc_request_base
    {
      std::string proof;
      std::vector<pq_aggregate_request_item> items;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(proof)
        KV_SERIALIZE(items)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<pq_aggregate_result> results;
      uint64_t verify_ms;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(results)
        KV_SERIALIZE(verify_ms)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  // a block proof (pq-block-aggregate) for transfers in the chain: this node drops their own proofs, and tells the others
  struct COMMAND_RPC_PQ_SUBMIT_COVER
  {
    struct request_t: public rpc_request_base
    {
      std::string proof;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(proof)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      uint64_t covered;
      uint64_t bundle_bytes;
      uint64_t store_bytes_before;
      uint64_t store_bytes_after;
      uint64_t verify_ms;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(covered)
        KV_SERIALIZE(bundle_bytes)
        KV_SERIALIZE(store_bytes_before)
        KV_SERIALIZE(store_bytes_after)
        KV_SERIALIZE(verify_ms)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct pq_output_info
  {
    uint64_t index;
    std::string owner_commitment;
    std::string amount_commitment;
    std::string note;
    std::string origin;
    // for an output of a transfer: the transfer's key images, in order, as one hex string (the wallet's input context)
    std::string input_key_images;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(index)
      KV_SERIALIZE(owner_commitment)
      KV_SERIALIZE(amount_commitment)
      KV_SERIALIZE(note)
      KV_SERIALIZE(origin)
      KV_SERIALIZE(input_key_images)
    END_KV_SERIALIZE_MAP()
  };

  struct COMMAND_RPC_PQ_GET_OUTPUTS
  {
    struct request_t: public rpc_request_base
    {
      uint64_t start;
      uint64_t count;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE_OPT(start, (uint64_t)0)
        KV_SERIALIZE_OPT(count, (uint64_t)1000)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      uint64_t total;
      std::vector<pq_output_info> outputs;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(total)
        KV_SERIALIZE(outputs)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct COMMAND_RPC_PQ_KEY_IMAGES_SPENT
  {
    struct request_t: public rpc_request_base
    {
      std::vector<std::string> key_images;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(key_images)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<bool> spent;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(spent)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  // the migrations and payments that wait for a block
  struct pq_pool_entry
  {
    std::string id;
    // migration, transfer or aggregate
    std::string kind;
    uint64_t bytes;
    uint64_t received;
    // of the outputs it migrates, and of the PQ outputs it spends
    std::vector<std::string> key_images;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(id)
      KV_SERIALIZE(kind)
      KV_SERIALIZE(bytes)
      KV_SERIALIZE(received)
      KV_SERIALIZE(key_images)
    END_KV_SERIALIZE_MAP()
  };

  struct COMMAND_RPC_PQ_GET_POOL
  {
    struct request_t: public rpc_request_base
    {
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<pq_pool_entry> items;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(items)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  // the items a block lists, in order
  struct COMMAND_RPC_PQ_GET_BLOCK_ITEMS
  {
    struct request_t: public rpc_request_base
    {
      uint64_t height;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(height)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      std::vector<std::string> ids;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(ids)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };
}
