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
    END_KV_SERIALIZE_MAP()
  };

  struct COMMAND_RPC_PQ_MIGRATE
  {
    struct request_t: public rpc_request_base
    {
      std::string path;
      std::string seed;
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

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(proof)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      pq_migration_entry migration;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
        KV_SERIALIZE(migration)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };

  struct pq_migration_status_entry
  {
    std::string key_image;
    std::string status;
    uint64_t waiting_time_left;
    std::string pq_owner_commitment;
    std::string pq_amount_commitment;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(key_image)
      KV_SERIALIZE(status)
      KV_SERIALIZE(waiting_time_left)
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

  struct COMMAND_RPC_PQ_TIME_UPDATE
  {
    struct request_t: public rpc_request_base
    {
      uint64_t time;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_request_base)
        KV_SERIALIZE(time)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;

    struct response_t: public rpc_response_base
    {
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_PARENT(rpc_response_base)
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
      std::string legacy_root;
      uint64_t zk_migrations;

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
        KV_SERIALIZE(legacy_root)
        KV_SERIALIZE(zk_migrations)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<response_t> response;
  };
}
