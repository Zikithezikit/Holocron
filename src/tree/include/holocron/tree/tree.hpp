#pragma once
// Spec: Note commitment tree and anchors (HOLO-TR-*).
//
// A depth-48 append-only Merkle tree over SHA3-512. The implementation keeps a
// sparse node map: every completed and partial subtree root is stored, so
// membership paths for any appended leaf are available without materialising
// the 2^48 positions.

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::tree {

inline constexpr std::size_t kLeafLevel = 0;
static_assert(core::kTreeDepth == 48);

// Empty position at a level: level 0 is H512(tag("empty")); every other level
// is node_hash(level, empty(level-1), empty(level-1)). HOLO-TR-1.
[[nodiscard]] core::FixedBytes<core::kHashBytes> empty_node(std::size_t level);

// node = H512(tag("node") || level || left || right). HOLO-TR-1.
[[nodiscard]] core::FixedBytes<core::kHashBytes> node_hash(
    std::size_t level, const core::FixedBytes<core::kHashBytes>& left,
    const core::FixedBytes<core::kHashBytes>& right);

class NoteTree {
 public:
  NoteTree() = default;

  // Appends in block order, then transaction order, then output order.
  void append(const core::FixedBytes<core::kHashBytes>& leaf);

  [[nodiscard]] std::size_t size() const noexcept { return leaves_.size(); }
  [[nodiscard]] core::FixedBytes<core::kHashBytes> root() const;
  [[nodiscard]] const core::FixedBytes<core::kHashBytes>& leaf(std::size_t index) const;

  // Sibling hashes from level 0 to level 47.
  [[nodiscard]] core::Result<std::vector<core::FixedBytes<core::kHashBytes>>> path(
      std::size_t index) const;

  // Recomputes the root from a leaf, its path and its position.
  [[nodiscard]] static core::Result<core::FixedBytes<core::kHashBytes>> root_from_path(
      const core::FixedBytes<core::kHashBytes>& leaf,
      std::span<const core::FixedBytes<core::kHashBytes>> path, std::uint64_t index);

  // HOLO-TR-4: a wallet keeps the complete tree locally. Exposed for tests.
  [[nodiscard]] const std::map<std::pair<std::size_t, std::uint64_t>,
                               core::FixedBytes<core::kHashBytes>>&
  nodes() const noexcept {
    return nodes_;
  }

 private:
  [[nodiscard]] core::FixedBytes<core::kHashBytes> at(std::size_t level, std::uint64_t index) const;

  std::map<std::pair<std::size_t, std::uint64_t>, core::FixedBytes<core::kHashBytes>> nodes_;
  std::vector<core::FixedBytes<core::kHashBytes>> leaves_;
};

// Anchor epochs: a root is recorded every 32 blocks. An anchor is eligible
// when it is at least 100 blocks deep and is one of the two most recent such
// epochs. HOLO-TR-2, HOLO-TR-3.
struct AnchorEpoch {
  std::uint64_t epoch{0};
  core::FixedBytes<core::kHashBytes> root{};
};

class AnchorTracker {
 public:
  // Rejects heights that are not a multiple of kAnchorEpochBlocks.
  [[nodiscard]] core::Status record(std::uint64_t height,
                                    const core::FixedBytes<core::kHashBytes>& root);

  // The most recent eligible anchor root, or NotFound.
  [[nodiscard]] core::Result<core::FixedBytes<core::kHashBytes>> most_recent_eligible(
      std::uint64_t current_height) const;

  [[nodiscard]] bool is_eligible(const core::FixedBytes<core::kHashBytes>& root,
                                 std::uint64_t current_height) const;

  [[nodiscard]] std::size_t size() const noexcept { return epochs_.size(); }

 private:
  [[nodiscard]] std::vector<AnchorEpoch> eligible_epochs(std::uint64_t current_height) const;

  std::vector<AnchorEpoch> epochs_;
};

}  // namespace holocron::tree
