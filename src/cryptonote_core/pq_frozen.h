// Legacy key images that have a merged post-quantum migration. The legacy chain refuses to spend them.
#pragma once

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
}
