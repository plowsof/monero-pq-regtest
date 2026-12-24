#include "pq_frozen.h"

#include <atomic>
#include <fstream>
#include <mutex>
#include <unordered_set>

#include <boost/filesystem.hpp>

#include "misc_log_ex.h"

namespace pq_frozen
{
  namespace
  {
    std::mutex lock;
    std::unordered_set<crypto::key_image> frozen;
    std::unordered_set<crypto::key_image> waits;
    std::string file_path;
    std::atomic<std::uint64_t> closes_at{0};
    std::atomic<bool> only_round{false};

    bool save_locked()
    {
      if (file_path.empty())
        return false;
      const std::string tmp = file_path + ".tmp";
      {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out)
          return false;
        for (const crypto::key_image& key_image : frozen)
          out.write(reinterpret_cast<const char*>(&key_image), sizeof(key_image));
        if (!out)
          return false;
      }
      boost::system::error_code ec;
      boost::filesystem::rename(tmp, file_path, ec);
      return !ec;
    }
  }

  bool load(const std::string& data_dir)
  {
    std::lock_guard<std::mutex> guard(lock);
    file_path = (boost::filesystem::path(data_dir) / "pq_frozen_key_images").string();
    frozen.clear();
    waits.clear();
    std::ifstream in(file_path, std::ios::binary);
    if (!in)
      return true;
    crypto::key_image key_image;
    while (in.read(reinterpret_cast<char*>(&key_image), sizeof(key_image)))
      frozen.insert(key_image);
    MGINFO("PQ migration: " << frozen.size() << " legacy key images are frozen");
    return true;
  }

  bool contains(const crypto::key_image& key_image)
  {
    std::lock_guard<std::mutex> guard(lock);
    return frozen.count(key_image) != 0;
  }

  void set_waiting(const std::vector<crypto::key_image>& key_images)
  {
    std::lock_guard<std::mutex> guard(lock);
    waits.clear();
    waits.insert(key_images.begin(), key_images.end());
  }

  bool waiting(const crypto::key_image& key_image)
  {
    std::lock_guard<std::mutex> guard(lock);
    return waits.count(key_image) != 0;
  }

  bool replace(const std::vector<crypto::key_image>& key_images)
  {
    std::lock_guard<std::mutex> guard(lock);
    frozen.clear();
    for (const crypto::key_image& key_image : key_images)
      frozen.insert(key_image);
    return save_locked();
  }

  std::size_t size()
  {
    std::lock_guard<std::mutex> guard(lock);
    return frozen.size();
  }

  void set_close_height(std::uint64_t height)
  {
    closes_at = height;
  }

  std::uint64_t close_height()
  {
    return closes_at;
  }

  bool keys_closed(std::uint64_t height)
  {
    const std::uint64_t at = closes_at;
    return at != 0 && height >= at;
  }

  void set_round_amounts(bool only)
  {
    only_round = only;
  }

  bool round_amounts()
  {
    return only_round;
  }
}
