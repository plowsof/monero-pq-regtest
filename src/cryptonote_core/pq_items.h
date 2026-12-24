// Post-quantum items: migrations of today's coins and post-quantum payments, each with its proof. They are too big for
// a block (a proof is megabytes), so a block lists only their IDs, in its miner transaction, and nodes send each other
// the items themselves. This is what the chain and the network ask of the code that knows the items
// (src/pq_migration, which links against this library). Regtest only: with no handler set, nothing here does anything.
//
// One block proof can take the place of the proofs of many payments. It travels as a bundle: the proof, and the payments
// without their own. A bundle has an ID too, but only a node that has one says so; blocks list items.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "cryptonote_basic/blobdatatype.h"
#include "cryptonote_basic/cryptonote_basic.h"

namespace pq_items
{
  // what became of an item a peer sent
  enum class taken
  {
    pooled,  // it waits for a block here now, or it is a bundle that this node had a use for: worth telling others
    kept,    // a block lists it, so it is kept, but it does not fit the chain as it is
    known,   // this node has it already
    refused, // it does not fit this node's chain or pool, or could not be checked: not the peer's fault
    bad      // it is wrong whatever the chain: no honest node sends it
  };

  class handler
  {
  public:
    virtual ~handler() {}

    // from the chain, which holds its lock

    // blocks were added or removed: bring the state in line
    virtual void follow_chain() = 0;
    // the items this block lists that this node does not have
    virtual std::vector<crypto::hash> missing(const cryptonote::block& b) = 0;
    // whether the items of this block, with these transactions, are right on top of the chain as it is
    virtual bool check_block(const cryptonote::block& b, const crypto::hash& id,
                             const std::vector<std::pair<cryptonote::transaction, cryptonote::blobdata>>& txs,
                             std::string& reason) = 0;
    // the items for the next block; its transactions spend these key images
    virtual std::vector<crypto::hash> pick(const std::vector<crypto::key_image>& spent) = 0;
    // a number that grows whenever pick could give something else on the same chain
    virtual std::uint64_t cookie() const = 0;

    // from the network, with no lock held

    // the items that wait for a block here and can be sent to others
    virtual std::vector<crypto::hash> pool() = 0;
    // items that were in blocks this node dropped, since the last call: they wait for a block again
    virtual std::vector<crypto::hash> returned() = 0;
    // whether items were refused that may fit since the last block came: then peers are worth asking again
    virtual bool ask_again() = 0;
    // whether there is no need to ask for this item or bundle: it is here, or it was refused
    virtual bool settled(const crypto::hash& id) = 0;
    // an item, or a bundle, as nodes send it. For an item whose own proof is gone: nothing, and the ID of the bundle it is
    // in, else zeros
    virtual bool get(const crypto::hash& id, std::string& blob, crypto::hash& bundle) = 0;
    // the ID of what a node sent, and if it is a bundle, then those of the items in it; empty if it is neither
    virtual std::vector<crypto::hash> ids_of(const std::string& blob) const = 0;
    // checks the proof (seconds) and takes the item or bundle; for_block: a block lists it, so keep it in any case
    virtual taken add(const std::string& blob, bool for_block, std::string& reason) = 0;
  };

  inline std::atomic<handler*>& current()
  {
    static std::atomic<handler*> h{nullptr};
    return h;
  }
  inline handler* get() { return current(); }
}
