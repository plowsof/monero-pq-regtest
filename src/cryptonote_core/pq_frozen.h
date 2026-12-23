// Legacy key images that have a merged post-quantum migration. The legacy chain refuses to spend them.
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

  // adds the key images and writes the list back to disk
  bool add(const std::vector<crypto::key_image>& key_images);

  // replaces the whole list (after a rollback of the migration) and writes it to disk
  bool replace(const std::vector<crypto::key_image>& key_images);

  std::size_t size();

  // from this block height on, today's keys no longer move coins: no old-style spends, and no migrations by keys;
  // 0 means never
  void set_close_height(std::uint64_t height);
  std::uint64_t close_height();
  // whether that holds for a block at this height
  bool keys_closed(std::uint64_t height);
}
