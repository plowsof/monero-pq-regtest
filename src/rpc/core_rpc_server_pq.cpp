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

    template <class Error>
    bool read_amounts(const std::vector<pq_shown_amount>& in, std::vector<pq_migration::shown_amount>& out, Error& error_resp)
    {
      for (const pq_shown_amount& a : in)
      {
        pq_migration::shown_amount shown = {};
        shown.amount = a.amount;
        if (!epee::string_tools::hex_to_pod(a.randomness, shown.randomness))
        {
          error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
          error_resp.message = "the randomness of an amount must be 64 hex characters";
          return false;
        }
        out.push_back(shown);
      }
      return true;
    }
  }

  bool core_rpc_server::on_pq_migrate(const COMMAND_RPC_PQ_MIGRATE::request& req, COMMAND_RPC_PQ_MIGRATE::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    return pq_migrate_or_build(req, res, error_resp, false);
  }

  bool core_rpc_server::on_pq_build_witness(const COMMAND_RPC_PQ_MIGRATE::request& req, COMMAND_RPC_PQ_MIGRATE::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    return pq_migrate_or_build(req, res, error_resp, true);
  }

  bool core_rpc_server::on_pq_submit_migration(const COMMAND_RPC_PQ_SUBMIT_MIGRATION::request& req, COMMAND_RPC_PQ_SUBMIT_MIGRATION::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string bin;
    if (req.proof.empty() || !epee::string_tools::parse_hexstr_to_binbuff(req.proof, bin))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "proof must be the hex of a pq-prove proof file";
      return false;
    }
    std::vector<std::string> hex_notes = req.notes;
    if (!req.note.empty())
      hex_notes.insert(hex_notes.begin(), req.note);
    std::vector<std::vector<std::uint8_t>> notes;
    for (const std::string& h : hex_notes)
    {
      std::string note;
      if (!epee::string_tools::parse_hexstr_to_binbuff(h, note))
      {
        error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
        error_resp.message = "notes must be hex";
        return false;
      }
      notes.emplace_back(note.begin(), note.end());
    }
    std::vector<pq_migration::shown_amount> amounts;
    if (!read_amounts(req.amounts, amounts, error_resp))
      return false;
    std::vector<pq_migration::migrate_item> items;
    std::string error;
    if (!m_pq->submit(std::vector<std::uint8_t>(bin.begin(), bin.end()), notes, amounts, items, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::migrate_item& item : items)
    {
      pq_migration_entry e = {};
      e.key_image = item.key_image;
      e.amount = item.amount;
      e.accepted = item.accepted;
      e.reason = item.reason;
      e.pq_owner_commitment = item.pq_owner_commitment;
      e.pq_amount_commitment = item.pq_amount_commitment;
      e.legacy_root = item.legacy_root;
      e.verify_ms = item.verify_ms;
      e.id = item.id;
      res.migrations.push_back(e);
    }
    if (!res.migrations.empty())
      res.migration = res.migrations.front();
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::pq_migrate_or_build(const COMMAND_RPC_PQ_MIGRATE::request& req, COMMAND_RPC_PQ_MIGRATE::response& res, epee::json_rpc::error& error_resp, bool build_only)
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
    request.seed_derived = req.seed_derived;
    request.scheme = req.scheme;
    request.spend_secret_key = req.spend_secret_key;
    request.view_secret_key = req.view_secret_key;
    request.key_images = req.key_images;
    request.subaddress_major_max = req.subaddress_major_max;
    request.subaddress_minor_max = req.subaddress_minor_max;
    request.pq_owner_commitment = req.pq_owner_commitment;
    request.build_only = build_only;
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
      e.witness_json = i.witness_json;
      e.legacy_root = i.legacy_root;
      e.verify_ms = i.verify_ms;
      e.id = i.id;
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
      e.amount = i.amount;
      e.pq_owner_commitment = i.pq_owner_commitment;
      e.pq_amount_commitment = i.pq_amount_commitment;
      res.statuses.push_back(e);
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
    res.supply = info.supply;
    res.migrated_amount = info.migrated_amount;
    res.waiting_amount = info.waiting_amount;
    res.keys_close_height = info.keys_close_height;
    res.keys_closed = info.keys_closed;
    res.round_amounts = info.round_amounts;
    res.legacy_root = info.legacy_root;
    res.zk_migrations = info.zk_migrations;
    res.pq_merges = info.pq_merges;
    res.pq_used_key_images = info.pq_used_key_images;
    res.pq_transfers = info.pq_transfers;
    res.pq_root = info.pq_root;
    res.pq_covered = info.pq_covered;
    res.store_bytes = info.store_bytes;
    res.block_items = info.block_items;
    res.pool_items = info.pool_items;
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_submit_cover(const COMMAND_RPC_PQ_SUBMIT_COVER::request& req, COMMAND_RPC_PQ_SUBMIT_COVER::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string bin;
    if (req.proof.empty() || !epee::string_tools::parse_hexstr_to_binbuff(req.proof, bin))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "proof must be the hex of a block proof";
      return false;
    }
    pq_migration::cover_result result = {};
    std::string error;
    if (!m_pq->submit_cover(std::vector<std::uint8_t>(bin.begin(), bin.end()), result, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    res.covered = result.covered;
    res.bundle_bytes = result.bundle_bytes;
    res.store_bytes_before = result.store_bytes_before;
    res.store_bytes_after = result.store_bytes_after;
    res.verify_ms = result.verify_ms;
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_submit_transfer(const COMMAND_RPC_PQ_SUBMIT_TRANSFER::request& req, COMMAND_RPC_PQ_SUBMIT_TRANSFER::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string bin;
    if (req.proof.empty() || !epee::string_tools::parse_hexstr_to_binbuff(req.proof, bin))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "proof must be the hex of a pq-wallet transfer proof";
      return false;
    }
    std::vector<std::vector<std::uint8_t>> notes;
    for (const std::string& hex : req.notes)
    {
      std::string n;
      if (!epee::string_tools::parse_hexstr_to_binbuff(hex, n))
      {
        error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
        error_resp.message = "notes must be hex";
        return false;
      }
      notes.emplace_back(n.begin(), n.end());
    }
    pq_migration::transfer_result result = {};
    std::string error;
    if (!m_pq->submit_transfer(std::vector<std::uint8_t>(bin.begin(), bin.end()), notes, result, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    res.accepted = result.accepted;
    res.reason = result.reason;
    res.key_images = result.key_images;
    res.fee = result.fee;
    res.pq_root = result.pq_root;
    res.verify_ms = result.verify_ms;
    res.id = result.id;
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_submit_aggregate(const COMMAND_RPC_PQ_SUBMIT_AGGREGATE::request& req, COMMAND_RPC_PQ_SUBMIT_AGGREGATE::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string bin;
    if (req.proof.empty() || !epee::string_tools::parse_hexstr_to_binbuff(req.proof, bin))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = "proof must be the hex of a pq-aggregate proof";
      return false;
    }
    std::vector<std::vector<std::vector<std::uint8_t>>> notes;
    std::vector<std::vector<pq_migration::shown_amount>> amounts;
    for (const pq_aggregate_request_item& item : req.items)
    {
      notes.emplace_back();
      amounts.emplace_back();
      if (!read_amounts(item.amounts, amounts.back(), error_resp))
        return false;
      for (const std::string& hex : item.notes)
      {
        std::string n;
        if (!epee::string_tools::parse_hexstr_to_binbuff(hex, n))
        {
          error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
          error_resp.message = "notes must be hex";
          return false;
        }
        notes.back().emplace_back(n.begin(), n.end());
      }
    }
    std::vector<pq_migration::aggregate_item> items;
    std::uint64_t verify_ms = 0;
    std::string error;
    if (!m_pq->submit_aggregate(std::vector<std::uint8_t>(bin.begin(), bin.end()), notes, amounts, items, verify_ms, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::aggregate_item& item : items)
    {
      pq_aggregate_result r = {};
      r.kind = item.is_transfer ? "transfer" : "migration";
      if (item.is_transfer)
      {
        r.accepted = item.transfer.accepted;
        r.reason = item.transfer.reason;
        r.key_images = item.transfer.key_images;
        r.fee = item.transfer.fee;
        r.id = item.transfer.id;
      }
      else
      {
        r.accepted = !item.migrations.empty();
        for (const pq_migration::migrate_item& m : item.migrations)
        {
          pq_migration_entry e = {};
          e.key_image = m.key_image;
          e.amount = m.amount;
          e.accepted = m.accepted;
          e.reason = m.reason;
          e.pq_owner_commitment = m.pq_owner_commitment;
          e.pq_amount_commitment = m.pq_amount_commitment;
          e.legacy_root = m.legacy_root;
          e.verify_ms = m.verify_ms;
          e.id = m.id;
          r.migrations.push_back(e);
          r.accepted = r.accepted && m.accepted;
          r.id = m.id;
          if (!m.accepted && r.reason.empty())
            r.reason = m.reason;
        }
      }
      res.results.push_back(r);
    }
    res.verify_ms = verify_ms;
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_get_outputs(const COMMAND_RPC_PQ_GET_OUTPUTS::request& req, COMMAND_RPC_PQ_GET_OUTPUTS::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::vector<pq_migration::pq_output_entry> outputs;
    std::string error;
    if (!m_pq->get_outputs(req.start, req.count, outputs, res.total, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_INTERNAL_ERROR;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::pq_output_entry& o : outputs)
      res.outputs.push_back({o.index, o.owner_commitment, o.amount_commitment, o.note, o.origin, o.input_key_images});
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_key_images_spent(const COMMAND_RPC_PQ_KEY_IMAGES_SPENT::request& req, COMMAND_RPC_PQ_KEY_IMAGES_SPENT::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string error;
    if (!m_pq->key_images_spent(req.key_images, res.spent, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_get_pool(const COMMAND_RPC_PQ_GET_POOL::request& req, COMMAND_RPC_PQ_GET_POOL::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::vector<pq_migration::pool_entry> items;
    std::string error;
    if (!m_pq->get_pool(items, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_INTERNAL_ERROR;
      error_resp.message = error;
      return false;
    }
    for (const pq_migration::pool_entry& i : items)
      res.items.push_back({i.id, i.kind, i.bytes, i.received, i.key_images});
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }

  bool core_rpc_server::on_pq_get_block_items(const COMMAND_RPC_PQ_GET_BLOCK_ITEMS::request& req, COMMAND_RPC_PQ_GET_BLOCK_ITEMS::response& res, epee::json_rpc::error& error_resp, const connection_context *ctx)
  {
    if (!pq_usable(m_core, m_pq, error_resp))
      return false;
    std::string error;
    if (!m_pq->get_block_items(req.height, res.ids, error))
    {
      error_resp.code = CORE_RPC_ERROR_CODE_WRONG_PARAM;
      error_resp.message = error;
      return false;
    }
    res.status = CORE_RPC_STATUS_OK;
    return true;
  }
}
