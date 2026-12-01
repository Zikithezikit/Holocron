#include "holocron/tree/tree.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "support.hpp"

namespace {

using Hash = holocron::core::FixedBytes<holocron::core::kHashBytes>;
using holocron::core::Byte;
using holocron::core::ErrCode;
using holocron::tree::AnchorTracker;
using holocron::tree::empty_node;
using holocron::tree::node_hash;
using holocron::tree::NoteTree;

[[nodiscard]] Hash make_leaf(std::uint8_t value) {
  Hash leaf{};
  leaf[0] = static_cast<Byte>(value);
  leaf[holocron::core::kHashBytes - 1] = static_cast<Byte>(value);
  return leaf;
}

void test_empty_tree() {
  const NoteTree tree;
  CHECK_EQ(tree.size(), std::size_t{0});
  CHECK_EQ(tree.root(), empty_node(holocron::core::kTreeDepth));
  CHECK(empty_node(0) != empty_node(1));
}

void test_single_leaf() {
  const Hash leaf = make_leaf(0xA1);
  NoteTree tree;
  tree.append(leaf);

  Hash expected = leaf;
  for (std::size_t level = 1; level <= holocron::core::kTreeDepth; ++level) {
    expected = node_hash(level, expected, empty_node(level - 1));
  }
  CHECK_EQ(tree.size(), std::size_t{1});
  CHECK_EQ(tree.root(), expected);

  const auto path = tree.path(0);
  CHECK(path.ok());
  CHECK_EQ(path.value().size(), holocron::core::kTreeDepth);

  const auto recomputed = NoteTree::root_from_path(leaf, path.value(), 0);
  CHECK(recomputed.ok());
  CHECK_EQ(recomputed.value(), tree.root());
}

void test_appends_and_paths() {
  std::vector<Hash> leaves;
  std::vector<Hash> roots;
  NoteTree tree;
  for (std::uint8_t i = 0; i < 5; ++i) {
    const Hash leaf = make_leaf(static_cast<std::uint8_t>(0x10 + i));
    leaves.push_back(leaf);
    tree.append(leaf);
    roots.push_back(tree.root());
  }

  CHECK_EQ(tree.size(), std::size_t{5});
  for (std::size_t i = 1; i < roots.size(); ++i) {
    CHECK(roots[i] != roots[i - 1]);
  }

  for (std::size_t i = 0; i < leaves.size(); ++i) {
    CHECK_EQ(tree.leaf(i), leaves[i]);

    const auto path = tree.path(i);
    CHECK(path.ok());
    CHECK_EQ(path.value().size(), holocron::core::kTreeDepth);

    const auto recomputed =
        NoteTree::root_from_path(leaves[i], path.value(), static_cast<std::uint64_t>(i));
    CHECK(recomputed.ok());
    CHECK_EQ(recomputed.value(), tree.root());
  }

  // Appends do not change earlier leaves.
  CHECK_EQ(tree.leaf(0), leaves[0]);

  const auto missing = tree.path(leaves.size());
  CHECK(!missing.ok());
  CHECK(missing.code() == ErrCode::OutOfRange);
}

void test_malformed_paths() {
  const Hash leaf = make_leaf(0x42);
  NoteTree tree;
  tree.append(leaf);

  const auto path = tree.path(0);
  CHECK(path.ok());

  const auto short_path =
      NoteTree::root_from_path(leaf, std::span<const Hash>(path.value()).first(47), 0);
  CHECK(!short_path.ok());
  CHECK(short_path.code() == ErrCode::InvalidSize);

  const auto wrong_index = NoteTree::root_from_path(leaf, path.value(), 1);
  CHECK(wrong_index.ok());
  CHECK(wrong_index.value() != tree.root());
}

void test_anchor_tracker() {
  AnchorTracker tracker;
  const Hash anchor0 = make_leaf(0x01);
  const Hash anchor32 = make_leaf(0x02);
  const Hash anchor64 = make_leaf(0x03);
  const Hash anchor96 = make_leaf(0x04);
  const Hash anchor128 = make_leaf(0x05);

  CHECK(!tracker.record(31, make_leaf(0xFF)).ok());

  CHECK(tracker.record(0, anchor0).ok());
  CHECK(tracker.record(32, anchor32).ok());
  CHECK(tracker.record(64, anchor64).ok());
  CHECK(tracker.record(96, anchor96).ok());
  CHECK(tracker.record(128, anchor128).ok());
  CHECK_EQ(tracker.size(), std::size_t{5});

  // 99 blocks deep is not enough.
  const auto none = tracker.most_recent_eligible(99);
  CHECK(!none.ok());
  CHECK(none.code() == ErrCode::NotFound);

  // Epoch 0 is exactly 100 blocks deep at height 100.
  const auto at100 = tracker.most_recent_eligible(100);
  CHECK(at100.ok());
  CHECK_EQ(at100.value(), anchor0);

  // At 132, epochs 0 and 32 are eligible; 32 is the most recent.
  const auto at132 = tracker.most_recent_eligible(132);
  CHECK(at132.ok());
  CHECK_EQ(at132.value(), anchor32);

  CHECK(tracker.is_eligible(anchor0, 132));
  CHECK(tracker.is_eligible(anchor32, 132));
  CHECK(!tracker.is_eligible(anchor64, 132));
  CHECK(!tracker.is_eligible(anchor0, 99));

  const auto duplicate = tracker.record(32, make_leaf(0xEE));
  CHECK(!duplicate.ok());
  CHECK(duplicate.code() == ErrCode::Duplicate);
}

}  // namespace

int main() {
  test_empty_tree();
  test_single_leaf();
  test_appends_and_paths();
  test_malformed_paths();
  test_anchor_tracker();
  return holocron::test::finish();
}
