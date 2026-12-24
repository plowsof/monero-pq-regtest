// Which post-quantum items (cryptonote_core/pq_items.h) this node wants, who has them, and who was asked. One node is
// asked for an item at a time; if it does not send it in time, the next one that has it is asked. If all it has is a
// bundle with the item in it, the item waits until the bundle was fetched.
#pragma once

#include <algorithm>
#include <chrono>
#include <map>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <boost/uuid/uuid.hpp>

#include "crypto/hash.h"

namespace cryptonote
{
  class pq_fetch
  {
  public:
    typedef boost::uuids::uuid peer;
    typedef std::chrono::steady_clock clock;

    // this peer has the item. False if it was asked before and did not send it, or if there is too much to fetch
    bool want(const crypto::hash& id, const peer& from, bool for_block)
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const auto failures = m_failed.find(from);
      if (failures != m_failed.end() && failures->second.count(id) != 0)
        return false;
      if (!for_block && m_wanted.size() >= max_wanted && m_wanted.count(id) == 0)
        return false;
      add(id, from, for_block);
      return true;
    }

    bool wants(const crypto::hash& id) const
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      return m_wanted.count(id) != 0;
    }

    bool for_block(const crypto::hash& id) const
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const auto it = m_wanted.find(id);
      return it != m_wanted.end() && it->second.for_block;
    }

    // whom to ask for what now
    std::vector<std::pair<peer, crypto::hash>> next()
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const clock::time_point now = clock::now();
      std::map<peer, std::size_t> busy;
      std::size_t all = 0;
      std::vector<crypto::hash> given_up;
      for (auto it = m_wanted.begin(); it != m_wanted.end();)
      {
        wanted& w = it->second;
        if (w.at == step::asked && now - w.since > max_wait())
          fail(it->first, w);
        if (w.at == step::idle && w.sources.empty())
        {
          given_up.push_back(it->first);
          it = m_wanted.erase(it);
          continue;
        }
        if (w.at == step::asked || w.at == step::here)
        {
          ++busy[w.sources.front()];
          ++all;
        }
        ++it;
      }
      for (const crypto::hash& id : given_up)
        settle(id, {});
      std::vector<std::pair<peer, crypto::hash>> ask;
      // what a block waits for goes first
      for (const bool first : {true, false})
        for (auto& e : m_wanted)
        {
          wanted& w = e.second;
          if (w.at != step::idle || w.for_block != first || all >= max_at_once)
            continue;
          const auto from = std::find_if(w.sources.begin(), w.sources.end(), [&](const peer& p) { return busy[p] < max_per_peer; });
          if (from == w.sources.end())
            continue;
          // the first source is the one that was asked
          std::iter_swap(w.sources.begin(), from);
          w.at = step::asked;
          w.since = now;
          ++busy[w.sources.front()];
          ++all;
          ask.emplace_back(w.sources.front(), e.first);
        }
      return ask;
    }

    // an item came: whether this peer was asked for it. It then counts as being looked at, until done or failed
    bool got(const crypto::hash& id, const peer& from)
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const auto it = m_wanted.find(id);
      if (it == m_wanted.end() || it->second.at != step::asked || it->second.sources.front() != from)
        return false;
      it->second.at = step::here;
      return true;
    }

    // the peer that was asked for the item has it in this bundle
    void follow(const crypto::hash& id, const crypto::hash& bundle)
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const auto it = m_wanted.find(id);
      if (it == m_wanted.end() || it->second.at != step::here)
        return;
      const peer from = it->second.sources.front();
      const auto failures = m_failed.find(from);
      // a bundle is in no other bundle
      if (id == bundle || it->second.is_bundle || (failures != m_failed.end() && failures->second.count(bundle) != 0))
        return fail(id, it->second);
      it->second.at = step::in_bundle;
      it->second.bundle = bundle;
      const bool for_block = it->second.for_block;
      add(bundle, from, for_block).is_bundle = true;
    }

    // it was looked at. items: what was in it, if it is a bundle
    void done(const crypto::hash& id, const std::vector<crypto::hash>& items = {})
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      m_wanted.erase(id);
      settle(id, items);
    }

    // the peer that was asked does not have it, or sent something else
    void failed(const crypto::hash& id)
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      const auto it = m_wanted.find(id);
      if (it != m_wanted.end() && it->second.at != step::idle)
        fail(id, it->second);
    }

    void forget(const peer& gone)
    {
      const std::lock_guard<std::mutex> guard(m_lock);
      m_failed.erase(gone);
      std::vector<crypto::hash> given_up;
      for (auto it = m_wanted.begin(); it != m_wanted.end();)
      {
        wanted& w = it->second;
        if (w.at == step::here)
        {
          ++it;
          continue;
        }
        if (w.at != step::idle && w.sources.front() == gone)
          w.at = step::idle;
        w.sources.erase(std::remove(w.sources.begin() + (w.at == step::idle ? 0 : 1), w.sources.end(), gone), w.sources.end());
        if (w.sources.empty())
        {
          given_up.push_back(it->first);
          it = m_wanted.erase(it);
        }
        else
          ++it;
      }
      for (const crypto::hash& id : given_up)
        settle(id, {});
    }

  private:
    static constexpr std::size_t max_wanted = 20000;
    static constexpr std::size_t max_at_once = 8;
    static constexpr std::size_t max_per_peer = 2;
    static std::chrono::seconds max_wait() { return std::chrono::seconds(120); }

    enum class step { idle, asked, here, in_bundle };

    struct wanted
    {
      std::vector<peer> sources;
      step at = step::idle;
      clock::time_point since;
      bool for_block = false;
      bool is_bundle = false;
      // in_bundle: the one to wait for. The first source is the peer that said so
      crypto::hash bundle = {};
    };

    wanted& add(const crypto::hash& id, const peer& from, bool for_block)
    {
      wanted& w = m_wanted[id];
      if (std::find(w.sources.begin(), w.sources.end(), from) == w.sources.end())
        w.sources.push_back(from);
      if (for_block && !w.for_block)
      {
        w.for_block = true;
        const auto bundle = w.at == step::in_bundle ? m_wanted.find(w.bundle) : m_wanted.end();
        if (bundle != m_wanted.end())
          bundle->second.for_block = true;
      }
      return w;
    }

    // nobody waits for this bundle any more: what it did not have in it is asked of the next peer
    void settle(const crypto::hash& bundle, const std::vector<crypto::hash>& items)
    {
      for (auto it = m_wanted.begin(); it != m_wanted.end();)
      {
        wanted& w = it->second;
        const bool waited = w.at == step::in_bundle && w.bundle == bundle;
        if (waited && std::find(items.begin(), items.end(), it->first) != items.end())
        {
          it = m_wanted.erase(it);
          continue;
        }
        if (waited)
          fail(it->first, w);
        ++it;
      }
    }

    void fail(const crypto::hash& id, wanted& w)
    {
      m_failed[w.sources.front()].insert(id);
      w.sources.erase(w.sources.begin());
      w.at = step::idle;
    }

    mutable std::mutex m_lock;
    std::unordered_map<crypto::hash, wanted> m_wanted;
    // what each peer could not send, as long as it is connected
    std::map<peer, std::unordered_set<crypto::hash>> m_failed;
  };
}
