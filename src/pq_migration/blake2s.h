// BLAKE2s-256: the hash of the PQ output tree and of the PQ commitments. The same as
// pq-zk/relation/src/blake2s.rs, which is checked against the blake2 crate; this copy is checked against that one's
// test vectors (self_test, at daemon start).
//
// H(tag; a, b, c) = BLAKE2s-256 of the 64-byte message a || b, unkeyed, with salt (tag, c0) and personalization
// (c1, c2): one compression. A digest is 32 bytes: 8 little-endian u32.
#pragma once

#include <array>
#include <cstdint>

namespace pq_blake2s
{
constexpr std::size_t DIGEST = 8;
constexpr std::size_t BYTES = 4 * DIGEST;
typedef std::array<std::uint32_t, DIGEST> digest;
typedef std::array<std::uint8_t, BYTES> bytes32;

constexpr std::uint32_t TAG_AMOUNT = 3;
constexpr std::uint32_t TAG_LEAF = 4;
constexpr std::uint32_t TAG_NODE = 5;

constexpr std::uint32_t IV[8] = {0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                                 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19};
constexpr std::uint8_t SIGMA[10][16] = {
  {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
  {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
  {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
  {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
  {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};

inline std::uint32_t rotr(std::uint32_t x, int n) { return x >> n | x << (32 - n); }

inline void g(std::uint32_t* v, int a, int b, int c, int d, std::uint32_t x, std::uint32_t y)
{
  v[a] = v[a] + v[b] + x;
  v[d] = rotr(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];
  v[b] = rotr(v[b] ^ v[c], 12);
  v[a] = v[a] + v[b] + y;
  v[d] = rotr(v[d] ^ v[a], 8);
  v[c] = v[c] + v[d];
  v[b] = rotr(v[b] ^ v[c], 7);
}

// H(tag; a, b, c)
inline digest hash(std::uint32_t tag, const digest& a, const digest& b, const std::uint32_t c[3])
{
  digest h;
  for (std::size_t i = 0; i < 8; ++i)
    h[i] = IV[i];
  h[0] ^= 0x01010020; // 32-byte digest, no key, fanout 1, depth 1
  h[4] ^= tag;
  h[5] ^= c[0];
  h[6] ^= c[1];
  h[7] ^= c[2];
  std::uint32_t m[16], v[16];
  for (std::size_t i = 0; i < 8; ++i)
  {
    m[i] = a[i];
    m[8 + i] = b[i];
    v[i] = h[i];
    v[8 + i] = IV[i];
  }
  v[12] ^= 64;         // t0: 64 bytes
  v[14] ^= 0xffffffff; // f0: last block
  for (const auto& s : SIGMA)
  {
    g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  digest out;
  for (std::size_t i = 0; i < 8; ++i)
    out[i] = h[i] ^ v[i] ^ v[i + 8];
  return out;
}

inline digest from_bytes(const std::uint8_t* b)
{
  digest d;
  for (std::size_t i = 0; i < DIGEST; ++i)
    d[i] = std::uint32_t(b[4 * i]) | std::uint32_t(b[4 * i + 1]) << 8 | std::uint32_t(b[4 * i + 2]) << 16
         | std::uint32_t(b[4 * i + 3]) << 24;
  return d;
}

inline bytes32 to_bytes(const digest& d)
{
  bytes32 b;
  for (std::size_t i = 0; i < DIGEST; ++i)
    for (std::size_t j = 0; j < 4; ++j)
      b[4 * i + j] = std::uint8_t(d[i] >> (8 * j));
  return b;
}

inline digest node(const digest& left, const digest& right)
{
  const std::uint32_t z[3] = {};
  return hash(TAG_NODE, left, right, z);
}

inline digest leaf(const digest& owner, const digest& amount_commitment)
{
  const std::uint32_t z[3] = {};
  return hash(TAG_LEAF, owner, amount_commitment, z);
}

// H(AMOUNT; r, 0, amount as two 32-bit words)
inline digest amount_commitment(std::uint64_t amount, const digest& r)
{
  const std::uint32_t c[3] = {std::uint32_t(amount), std::uint32_t(amount >> 32), 0};
  return hash(TAG_AMOUNT, r, digest{}, c);
}

// byte forms, as the daemon stores commitments and tree nodes
inline bytes32 amount_commitment_bytes(std::uint64_t amount, const std::uint8_t* r)
{
  return to_bytes(amount_commitment(amount, from_bytes(r)));
}

inline bytes32 leaf_bytes(const std::uint8_t* owner, const std::uint8_t* amount_commitment)
{
  return to_bytes(leaf(from_bytes(owner), from_bytes(amount_commitment)));
}

inline bytes32 node_bytes(const bytes32& left, const bytes32& right)
{
  return to_bytes(node(from_bytes(left.data()), from_bytes(right.data())));
}

// the test vectors of pq-zk/relation/src/blake2s.rs (print_vectors_for_cpp)
inline bool self_test()
{
  digest z{};
  for (int h = 0; h < 32; ++h)
    z = node(z, z);
  const digest want_zero32 = {0xd7f33f03, 0xfa4e97d4, 0xdf9546fc, 0xcf275567, 0xbbd2f7cb, 0x77ecd07e, 0x998ae387, 0x362b58c2};
  digest one, two, three;
  one.fill(1);
  two.fill(2);
  three.fill(3);
  const digest want_leaf = {0x5a8cefc8, 0x6d7b9b42, 0x80a84c67, 0x165de4c1, 0x6a8875e2, 0x6c58d8eb, 0xe668dbcf, 0x7ceca037};
  const digest want_amount = {0xfff3456e, 0xd5fa86db, 0x9afb0533, 0x023d71ec, 0xcbd17056, 0x5ecb61cd, 0x6f6eac2d, 0x5b47820e};
  return z == want_zero32 && leaf(one, two) == want_leaf && amount_commitment(5000000000000ull, three) == want_amount;
}
}
