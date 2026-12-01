#pragma once
// Appendix B: domain separation tags. Every hash, XOF and KMAC invocation
// begins with one of these. The strings are defined once here and nowhere else
// (HOLO-CR-3).

#include <algorithm>
#include <array>
#include <cstddef>
#include <string_view>

#include "holocron/core/core.hpp"

namespace holocron::core {

enum class Tag : unsigned char {
  Sk,
  Ak,
  Nk,
  Dk,
  KemMlKem,
  KemMce,
  KemX448,
  Kaiburr,
  Owner,
  Addr,
  Cm,
  Leaf,
  Node,
  Empty,
  Nf,
  Rho,
  RhoCb,
  Sighash,
  Aead,
  Enc,
  AckId,
  Ack,
  Inbox,
  Ratchet,
  // Tags added for secondary hashes Appendix B does not list yet (block and
  // transaction hashing, coinbase roots, directory documents, mempool stamps,
  // master-secret mixing). Kept in this one table; see IMPLEMENTATION.md.
  Ms,
  Block,
  Txid,
  TxRoot,
  CoinbaseRoot,
  Directory,
  Stamp,
};

namespace detail {

struct TagEntry {
  Tag id;
  std::string_view text;
};

// Full tag strings, including the "holocron/v1/" prefix.
inline constexpr std::array<TagEntry, 31> kTagTable{{
    {.id = Tag::Sk, .text = "holocron/v1/sk"},
    {.id = Tag::Ak, .text = "holocron/v1/ak"},
    {.id = Tag::Nk, .text = "holocron/v1/nk"},
    {.id = Tag::Dk, .text = "holocron/v1/dk"},
    {.id = Tag::KemMlKem, .text = "holocron/v1/kem-mlkem"},
    {.id = Tag::KemMce, .text = "holocron/v1/kem-mce"},
    {.id = Tag::KemX448, .text = "holocron/v1/kem-x448"},
    {.id = Tag::Kaiburr, .text = "holocron/v1/kaiburr"},
    {.id = Tag::Owner, .text = "holocron/v1/owner"},
    {.id = Tag::Addr, .text = "holocron/v1/addr"},
    {.id = Tag::Cm, .text = "holocron/v1/cm"},
    {.id = Tag::Leaf, .text = "holocron/v1/leaf"},
    {.id = Tag::Node, .text = "holocron/v1/node"},
    {.id = Tag::Empty, .text = "holocron/v1/empty"},
    {.id = Tag::Nf, .text = "holocron/v1/nf"},
    {.id = Tag::Rho, .text = "holocron/v1/rho"},
    {.id = Tag::RhoCb, .text = "holocron/v1/rho-cb"},
    {.id = Tag::Sighash, .text = "holocron/v1/sighash"},
    {.id = Tag::Aead, .text = "holocron/v1/aead"},
    {.id = Tag::Enc, .text = "holocron/v1/enc"},
    {.id = Tag::AckId, .text = "holocron/v1/ack-id"},
    {.id = Tag::Ack, .text = "holocron/v1/ack"},
    {.id = Tag::Inbox, .text = "holocron/v1/inbox"},
    {.id = Tag::Ratchet, .text = "holocron/v1/ratchet"},
    {.id = Tag::Ms, .text = "holocron/v1/ms"},
    {.id = Tag::Block, .text = "holocron/v1/block"},
    {.id = Tag::Txid, .text = "holocron/v1/txid"},
    {.id = Tag::TxRoot, .text = "holocron/v1/tx-root"},
    {.id = Tag::CoinbaseRoot, .text = "holocron/v1/cb-root"},
    {.id = Tag::Directory, .text = "holocron/v1/directory"},
    {.id = Tag::Stamp, .text = "holocron/v1/stamp"},
}};

}  // namespace detail

[[nodiscard]] constexpr std::string_view tag_text(Tag tag) {
  for (const auto& entry : detail::kTagTable) {
    if (entry.id == tag) {
      return entry.text;
    }
  }
  return {};
}

// Compile-time check: every tag carries the protocol prefix.
constexpr bool tags_well_formed() {
  return std::ranges::all_of(detail::kTagTable, [](const detail::TagEntry& entry) {
    return entry.text.starts_with(kProtocolName);
  });
}
static_assert(tags_well_formed(), "every tag must start with holocron/v1/");

}  // namespace holocron::core
