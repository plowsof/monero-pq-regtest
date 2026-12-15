// Poseidon2 over KoalaBear (p = 2^31 - 2^24 + 1), width 32, as Plonky3 defines it: the hash of the PQ output tree
// and of the PQ commitments. The same as pq-zk/relation/src/poseidon2.rs, which is checked against Plonky3; this copy
// is checked against that one's test vectors (self_test, at daemon start).
//
// H(tag; a, b, c) = the first 12 elements of Poseidon2(a || b || c || tag). A digest is 48 bytes: 12 little-endian
// u32, each below p.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>

#include "poseidon2_constants.h"

namespace pq_poseidon2
{
constexpr std::size_t WIDTH = 32;
constexpr std::size_t DIGEST = 12;
constexpr std::size_t BYTES = 4 * DIGEST;
typedef std::array<std::uint32_t, WIDTH> state;
typedef std::array<std::uint32_t, DIGEST> digest;

enum : std::uint32_t
{
  TAG_APK = 1,
  TAG_OWNER = 2,
  TAG_AMOUNT = 3,
  TAG_LEAF = 4,
  TAG_NODE = 5,
  TAG_KEY_IMAGE = 6
};

inline std::uint32_t add(std::uint32_t a, std::uint32_t b)
{
  const std::uint64_t s = std::uint64_t(a) + b;
  return std::uint32_t(s >= P ? s - P : s);
}

inline std::uint32_t mul(std::uint32_t a, std::uint32_t b)
{
  return std::uint32_t(std::uint64_t(a) * b % P);
}

inline std::uint32_t cube(std::uint32_t x)
{
  return mul(mul(x, x), x);
}

// [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
inline void m4(std::uint32_t* x)
{
  const std::uint32_t a = x[0], b = x[1], c = x[2], d = x[3];
  const std::uint32_t t01 = add(a, b), t23 = add(c, d), t0123 = add(t01, t23);
  const std::uint32_t t01123 = add(t0123, b), t01233 = add(t0123, d);
  x[3] = add(t01233, add(a, a));
  x[1] = add(t01123, add(c, c));
  x[0] = add(t01123, t01);
  x[2] = add(t01233, t23);
}

inline void external_layer(state& s)
{
  for (std::size_t i = 0; i < WIDTH; i += 4)
    m4(&s[i]);
  std::uint32_t sums[4] = {0, 0, 0, 0};
  for (std::size_t i = 0; i < WIDTH; ++i)
    sums[i % 4] = add(sums[i % 4], s[i]);
  for (std::size_t i = 0; i < WIDTH; ++i)
    s[i] = add(s[i], sums[i % 4]);
}

inline void internal_layer(state& s)
{
  std::uint32_t sum = 0;
  for (std::uint32_t x : s)
    sum = add(sum, x);
  for (std::size_t i = 0; i < WIDTH; ++i)
    s[i] = add(sum, mul(DIAG[i], s[i]));
}

// every element must be below p
inline void permute(state& s)
{
  external_layer(s);
  for (const auto& rc : RC_INITIAL)
  {
    for (std::size_t i = 0; i < WIDTH; ++i)
      s[i] = cube(add(s[i], rc[i]));
    external_layer(s);
  }
  for (std::uint32_t c : RC_INTERNAL)
  {
    s[0] = cube(add(s[0], c));
    internal_layer(s);
  }
  for (const auto& rc : RC_FINAL)
  {
    for (std::size_t i = 0; i < WIDTH; ++i)
      s[i] = cube(add(s[i], rc[i]));
    external_layer(s);
  }
}

inline digest hash(std::uint32_t tag, const digest& a, const digest& b, const std::uint32_t c[7])
{
  state s{};
  for (std::size_t i = 0; i < DIGEST; ++i)
  {
    s[i] = a[i];
    s[DIGEST + i] = b[i];
  }
  for (std::size_t i = 0; i < 7; ++i)
    s[2 * DIGEST + i] = c[i];
  s[WIDTH - 1] = tag;
  permute(s);
  digest d;
  for (std::size_t i = 0; i < DIGEST; ++i)
    d[i] = s[i];
  return d;
}

// 48 bytes to a digest: false unless every little-endian u32 is below p
inline bool from_bytes(const std::uint8_t* b, digest& d)
{
  for (std::size_t i = 0; i < DIGEST; ++i)
  {
    d[i] = std::uint32_t(b[4 * i]) | std::uint32_t(b[4 * i + 1]) << 8 | std::uint32_t(b[4 * i + 2]) << 16
         | std::uint32_t(b[4 * i + 3]) << 24;
    if (d[i] >= P)
      return false;
  }
  return true;
}

inline std::array<std::uint8_t, BYTES> to_bytes(const digest& d)
{
  std::array<std::uint8_t, BYTES> b;
  for (std::size_t i = 0; i < DIGEST; ++i)
    for (std::size_t j = 0; j < 4; ++j)
      b[4 * i + j] = std::uint8_t(d[i] >> (8 * j));
  return b;
}

inline digest node(const digest& left, const digest& right)
{
  const std::uint32_t z[7] = {};
  return hash(TAG_NODE, left, right, z);
}

inline digest leaf(const digest& owner, const digest& amount_commitment)
{
  const std::uint32_t z[7] = {};
  return hash(TAG_LEAF, owner, amount_commitment, z);
}

inline digest amount_commitment(std::uint64_t amount, const digest& r)
{
  const std::uint32_t c[7] = {std::uint32_t(amount & 0xffff), std::uint32_t(amount >> 16 & 0xffff),
                              std::uint32_t(amount >> 32 & 0xffff), std::uint32_t(amount >> 48), 0, 0, 0};
  return hash(TAG_AMOUNT, r, digest{}, c);
}

// 48 bytes as 12 little-endian u32, each taken mod p (the convention of pq-zk/relation/src/transfer.rs for every
// PQ value; the hash's own outputs are below p and pass unchanged)
inline digest from_random(const std::uint8_t* b)
{
  digest d;
  for (std::size_t i = 0; i < DIGEST; ++i)
    d[i] = (std::uint32_t(b[4 * i]) | std::uint32_t(b[4 * i + 1]) << 8 | std::uint32_t(b[4 * i + 2]) << 16
            | std::uint32_t(b[4 * i + 3]) << 24) % P;
  return d;
}

// byte forms, as the daemon stores commitments and tree nodes
typedef std::array<std::uint8_t, BYTES> bytes48;

inline bytes48 amount_commitment_bytes(std::uint64_t amount, const std::uint8_t* r)
{
  return to_bytes(amount_commitment(amount, from_random(r)));
}

inline bytes48 leaf_bytes(const std::uint8_t* owner, const std::uint8_t* amount_commitment)
{
  return to_bytes(leaf(from_random(owner), from_random(amount_commitment)));
}

inline bytes48 node_bytes(const bytes48& left, const bytes48& right)
{
  return to_bytes(node(from_random(left.data()), from_random(right.data())));
}

// the test vectors of pq-zk/p3-transfer/tests/poseidon2.rs (print_vectors_for_cpp)
inline bool self_test()
{
  state s;
  for (std::size_t i = 0; i < WIDTH; ++i)
    s[i] = std::uint32_t(std::uint64_t(i) * 0x01010101u % P);
  permute(s);
  const digest want_permute = {0x4c3cbd13, 0x0a1016d4, 0x2eaaebad, 0x72f41407,
                               0x41a21bc0, 0x3fc354bb, 0x109c18ce, 0x06c04df3,
                               0x0d65e71c, 0x5be8624a, 0x0ffcf517, 0x587bb53a};
  digest z{};
  for (int h = 0; h < 32; ++h)
    z = node(z, z);
  const digest want_zero32 = {0x636e2159, 0x5dc1713f, 0x6b3918c0, 0x600a8f0b,
                              0x066e8334, 0x42f254b5, 0x1363be9b, 0x2aa9f38f,
                              0x62eb4585, 0x60cb95ad, 0x55fc8681, 0x09c11a44};
  digest one, two, three;
  one.fill(1);
  two.fill(2);
  three.fill(3);
  const digest want_leaf = {0x545131bc, 0x536004ea, 0x7c599916, 0x22030d4e,
                            0x5f364292, 0x24702cde, 0x79846938, 0x4c9a3658,
                            0x2d95f76a, 0x36856299, 0x494ed75e, 0x04a8788a};
  const digest want_amount = {0x03173f07, 0x246e9a16, 0x4b59ec53, 0x4313975a,
                              0x35ae617f, 0x1d4d7ca9, 0x765d4e6e, 0x44a6744f,
                              0x1d9e9dc4, 0x71dea6f4, 0x4fffec42, 0x62025940};
  for (std::size_t i = 0; i < DIGEST; ++i)
    if (s[i] != want_permute[i])
      return false;
  return z == want_zero32 && leaf(one, two) == want_leaf && amount_commitment(5000000000000ull, three) == want_amount;
}
}
