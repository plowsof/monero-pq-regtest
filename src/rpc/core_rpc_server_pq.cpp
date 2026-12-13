// RPC handlers of the post-quantum migration proof of concept.
#include "core_rpc_server.h"
#include "core_rpc_server_error_codes.h"
#include "pq_migration/pq_migration.h"

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "daemon.rpc"

namespace cryptonote
{
  namespace
  {
    template <class Error>
    bool pq_usable(const core& c, const std::unique_ptr<pq_migration::manager>& pq, Error& error_resp)
    {
      if (c.get_nettype() != FAKECHAIN)
      {
        error_resp.code = CORE_RPC_ERROR_CODE_REGTEST_REQUIRED;
        error_resp.message = "The PQ migration runs on regtest only";
        return false;
      }
      if (!pq)
      {
        error_resp.code = CORE_RPC_ERROR_CODE_INTERNAL_ERROR;
        error_resp.message = "The PQ migration is not set up";
        return false;
      }
      return true;
    }
  }

  bool core_rpc_server::on_pq_migrate(const COMMAND_RPC_PQ_MIGRATE::request& req, COMMAND_RPC_PQ_MIGRATE::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;

    pq_migration::migrate_request request = {};
    if (req.path == "seed")
      request.path = PQHF16::MigrationPath::seed;
    else if (req.path == "spend_key_and_view_key")
      request.path = PQHF16::MigrationPath::spend_key_and_view_key;
    else if (req.path == "spend_key")
      request.path = PQHF16::MigrationPath::spend_key;
    else
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "path must be seed, spend_key_and_view_key or spend_key";
      return false;
    }
    request.seed = req.seed;
    request.spend_secret_key = req.spend_secret_key;
    request.view_secret_key = req.view_secret_key;
    request.key_images = req.key_images;
    request.subaddress_major_max = req.subaddress_major_max;
    request.subaddress_minor_max = req.subaddress_minor_max;
    request.pq_owner_commitment = req.pq_owner_commitment;
    if (request.subaddress_major_max > 50 || request.subaddress_minor_max > 1000)
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "subaddress range too large (major at most 50, minor at most 1000)";
      return false;
    }

    std::vector<pq_migration::migrate_item> items;
    std::string error;
    if (!m_pq->migrate(request, items, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::migrate_item& i : items)
    {
      pq_migration_entry e;
      e.key_image = i.key_image;
      e.amount = i.amount;
      e.output_index = i.output_index;
      e.subaddress_major = i.subaddress_major;
      e.subaddress_minor = i.subaddress_minor;
      e.accepted = i.accepted;
      e.reason = i.reason;
      e.pq_owner_commitment = i.pq_owner_commitment;
      e.pq_amount_commitment = i.pq_amount_commitment;
      e.pq_amount_randomness = i.pq_amount_randomness;
      res.migrations.push_back(e);
    }
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_migration_status(const COMMAND_RPC_PQ_MIGRATION_STATUS::request& req, COMMAND_RPC_PQ_MIGRATION_STATUS::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::vector<pq_migration::status_item> items;
    std::string error;
    if (!m_pq->status(req.key_images, items, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::status_item& i : items)
    {
      pq_migration_status_entry e;
      e.key_image = i.key_image;
      e.status = i.status;
      e.waiting_time_left = i.waiting_time_left;
      e.pq_owner_commitment = i.pq_owner_commitment;
      e.pq_amount_commitment = i.pq_amount_commitment;
      res.statuses.push_back(e);
    }
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_time_update(const COMMAND_RPC_PQ_TIME_UPDATE::request& req, COMMAND_RPC_PQ_TIME_UPDATE::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string error;
    if (!m_pq->time_update(req.time, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_migration_info(const COMMAND_RPC_PQ_MIGRATION_INFO::request& req, COMMAND_RPC_PQ_MIGRATION_INFO::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    pq_migration::info info = {};
    std::string error;
    if (!m_pq->get_info(info, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_INTERNAL_ERROR;
      error_resp.message = error;
      return false;
    }
    res.height = info.height;
    res.legacy_outputs = info.legacy_outputs;
    res.legacy_used_key_images = info.legacy_used_key_images;
    res.merges = info.merges;
    res.migrated = info.migrated;
    res.pq_outputs = info.pq_outputs;
    res.frozen = info.frozen;
    res.time = info.time;
    res.delay = info.delay;
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }
}
