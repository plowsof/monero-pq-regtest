// Legacy key images whose post-quantum migration is in a block: the legacy chain refuses to spend them. Those whose
// migration still waits for a block are only kept out of the transaction pool.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "crypto/crypto.h"

namespace pq_frozen
{
  // reads the list from <data_dir>/pq_frozen_key_images; a missing file is an empty list
  bool load(const std::string& data_dir);

  bool contains(const crypto::key_image& key_image);

  // replaces the whole list and writes it to disk
  bool replace(const std::vector<crypto::key_image>& key_images);

  // the key images whose migration waits for a block; not on disk
  void set_waiting(const std::vector<crypto::key_image>& key_images);
  bool waiting(const crypto::key_image& key_image);

  std::size_t size();

  // from this block height on, today's keys no longer move coins: no old-style spends, and no migrations by keys;
  // 0 means never
  void set_close_height(std::uint64_t height);
  std::uint64_t close_height();
  // whether that holds for a block at this height
  bool keys_closed(std::uint64_t height);

  // whether only round amounts may migrate
  void set_round_amounts(bool only);
  bool round_amounts();
}
