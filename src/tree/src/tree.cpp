#include "holocron/tree/tree.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <utility>

#include "holocron/core/bytes.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::tree {
namespace {

using Hash = core::FixedBytes<core::kHashBytes>;

// The level is encoded as an 8-byte little-endian u64 (HOLO-TR-1). The width is
// fixed here so every node hash is unambiguous; it is stable and internally
// consistent with the empty-node and path computations.
[[nodiscard]] std::array<core::Byte, 8> encode_level(std::size_t level) {
  const auto value = static_cast<std::uint64_t>(level);
  std::array<core::Byte, 8> encoded{};
  for (std::size_t i = 0; i < encoded.size(); ++i) {
    encoded.at(i) = static_cast<core::Byte>((value >> (8 * i)) & 0xFFU);
  }
  return encoded;
}

}  // namespace

// HOLO-TR-1: node = H512(tag("node") || level || left || right), level as an
// 8-byte little-endian u64.
[[nodiscard]] Hash node_hash(std::size_t level, const Hash& left, const Hash& right) {
  const auto encoded_level = encode_level(level);
  return crypto::sha3_512(
      core::Tag::Node, {core::view_of(encoded_level), core::view_of(left), core::view_of(right)});
}

// HOLO-TR-1: level 0 is H512(tag("empty")); every other level hashes the two
// empty children of the level below it.
[[nodiscard]] Hash empty_node(std::size_t level) {
  static const std::array<Hash, core::kTreeDepth + 1> cache = [] {
    std::array<Hash, core::kTreeDepth + 1> nodes{};
    nodes.at(0) = crypto::sha3_512(core::Tag::Empty, core::ByteView{});
    for (std::size_t current = 1; current < nodes.size(); ++current) {
      nodes.at(current) = node_hash(current, nodes.at(current - 1), nodes.at(current - 1));
    }
    return nodes;
  }();

  if (level >= cache.size()) {
    return Hash{};
  }
  return cache.at(level);
}

Hash NoteTree::at(std::size_t level, std::uint64_t index) const {
  const auto it = nodes_.find({level, index});
  if (it == nodes_.end()) {
    return empty_node(level);
  }
  return it->second;
}

// HOLO-TR-1: append a leaf and rebuild every ancestor, filling absent
// positions with the empty subtree root for that level.
void NoteTree::append(const Hash& leaf) {
  const auto index = leaves_.size();
  leaves_.push_back(leaf);
  nodes_[{kLeafLevel, index}] = leaf;

  for (std::size_t level = 1; level <= core::kTreeDepth; ++level) {
    const auto parent = index >> level;
    const auto left = at(level - 1, 2 * parent);
    const auto right = at(level - 1, (2 * parent) + 1);
    nodes_[{level, parent}] = node_hash(level, left, right);
  }
}

Hash NoteTree::root() const { return at(core::kTreeDepth, 0); }

// Programmer-facing accessor: an out-of-range index yields the zero leaf rather
// than reading past the end of leaves_.
const Hash& NoteTree::leaf(std::size_t index) const {
  static const Hash zero{};
  if (index >= leaves_.size()) {
    return zero;
  }
  return leaves_[index];
}

// HOLO-TR-1: sibling hashes from level 0 to level 47.
core::Result<std::vector<Hash>> NoteTree::path(std::size_t index) const {
  if (index >= leaves_.size()) {
    return core::Result<std::vector<Hash>>::err(core::ErrCode::OutOfRange,
                                                "leaf index out of range");
  }

  std::vector<Hash> siblings;
  siblings.reserve(core::kTreeDepth);
  for (std::size_t level = 0; level < core::kTreeDepth; ++level) {
    siblings.push_back(at(level, (index >> level) ^ 1U));
  }
  return core::Result<std::vector<Hash>>::ok(std::move(siblings));
}

core::Result<Hash> NoteTree::root_from_path(const Hash& leaf, std::span<const Hash> path,
                                            std::uint64_t index) {
  if (path.size() != core::kTreeDepth) {
    return core::Result<Hash>::err(core::ErrCode::InvalidSize,
                                   "membership path must have 48 siblings");
  }

  Hash current = leaf;
  for (std::size_t level = 0; level < core::kTreeDepth; ++level) {
    const Hash& sibling = path[level];
    if (((index >> level) & 1U) != 0) {
      current = node_hash(level + 1, sibling, current);
    } else {
      current = node_hash(level + 1, current, sibling);
    }
  }
  return core::Result<Hash>::ok(current);
}

// HOLO-TR-2: roots are recorded at anchor epochs, every 32 blocks.
core::Status AnchorTracker::record(std::uint64_t height, const Hash& root) {
  if (height % static_cast<std::uint64_t>(core::kAnchorEpochBlocks) != 0) {
    return core::Status{core::ErrCode::InvalidArgument,
                        "anchor height must be a multiple of the epoch length"};
  }
  if (!epochs_.empty()) {
    for (const auto& epoch : epochs_) {
      if (epoch.epoch == height) {
        return core::Status{core::ErrCode::Duplicate, "anchor epoch already recorded"};
      }
    }
    if (height < epochs_.back().epoch) {
      return core::Status{core::ErrCode::InvalidArgument,
                          "anchor epochs must be recorded in increasing order"};
    }
  }

  epochs_.push_back(AnchorEpoch{.epoch = height, .root = root});
  return core::Status::success();
}

// HOLO-TR-2: eligible means at least 100 blocks deep and one of the two most
// recent such epochs (most recent last).
std::vector<AnchorEpoch> AnchorTracker::eligible_epochs(std::uint64_t current_height) const {
  std::vector<AnchorEpoch> eligible;
  for (const auto& epoch : epochs_) {
    if (current_height >= epoch.epoch &&
        current_height - epoch.epoch >= static_cast<std::uint64_t>(core::kAnchorDepthBlocks)) {
      eligible.push_back(epoch);
      if (eligible.size() > 2) {
        eligible.erase(eligible.begin());
      }
    }
  }
  return eligible;
}

// HOLO-TR-3: wallets use the most recent eligible anchor.
core::Result<Hash> AnchorTracker::most_recent_eligible(std::uint64_t current_height) const {
  const auto eligible = eligible_epochs(current_height);
  if (eligible.empty()) {
    return core::Result<Hash>::err(core::ErrCode::NotFound, "no eligible anchor");
  }
  return core::Result<Hash>::ok(eligible.back().root);
}

// HOLO-TR-2: an anchor is eligible only if its root is one of the eligible
// epoch roots. Each comparison is constant-time.
bool AnchorTracker::is_eligible(const Hash& root, std::uint64_t current_height) const {
  const auto eligible = eligible_epochs(current_height);
  return std::ranges::any_of(eligible, [&root](const AnchorEpoch& epoch) {
    return core::bytes_equal(core::view_of(root), core::view_of(epoch.root));
  });
}

}  // namespace holocron::tree
