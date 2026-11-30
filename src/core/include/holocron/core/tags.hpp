#pragma once
// Appendix B: domain separation tags. Every hash, XOF and KMAC invocation
// begins with one of these. The strings are defined once here and nowhere else
// (HOLO-CR-3).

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
    {Tag::Sk, "holocron/v1/sk"},
    {Tag::Ak, "holocron/v1/ak"},
    {Tag::Nk, "holocron/v1/nk"},
    {Tag::Dk, "holocron/v1/dk"},
    {Tag::KemMlKem, "holocron/v1/kem-mlkem"},
    {Tag::KemMce, "holocron/v1/kem-mce"},
    {Tag::KemX448, "holocron/v1/kem-x448"},
    {Tag::Kaiburr, "holocron/v1/kaiburr"},
    {Tag::Owner, "holocron/v1/owner"},
    {Tag::Addr, "holocron/v1/addr"},
    {Tag::Cm, "holocron/v1/cm"},
    {Tag::Leaf, "holocron/v1/leaf"},
    {Tag::Node, "holocron/v1/node"},
    {Tag::Empty, "holocron/v1/empty"},
    {Tag::Nf, "holocron/v1/nf"},
    {Tag::Rho, "holocron/v1/rho"},
    {Tag::RhoCb, "holocron/v1/rho-cb"},
    {Tag::Sighash, "holocron/v1/sighash"},
    {Tag::Aead, "holocron/v1/aead"},
    {Tag::Enc, "holocron/v1/enc"},
    {Tag::AckId, "holocron/v1/ack-id"},
    {Tag::Ack, "holocron/v1/ack"},
    {Tag::Inbox, "holocron/v1/inbox"},
    {Tag::Ratchet, "holocron/v1/ratchet"},
    {Tag::Ms, "holocron/v1/ms"},
    {Tag::Block, "holocron/v1/block"},
    {Tag::Txid, "holocron/v1/txid"},
    {Tag::TxRoot, "holocron/v1/tx-root"},
    {Tag::CoinbaseRoot, "holocron/v1/cb-root"},
    {Tag::Directory, "holocron/v1/directory"},
    {Tag::Stamp, "holocron/v1/stamp"},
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
  for (const auto& entry : detail::kTagTable) {
    if (!entry.text.starts_with(kProtocolName)) {
      return false;
    }
  }
  return true;
}
static_assert(tags_well_formed(), "every tag must start with holocron/v1/");

}  // namespace holocron::core
