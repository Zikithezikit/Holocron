#pragma once
// Spec: Blocks and consensus (HOLO-BC-*), Fees, capacity and denial of service.
//
// Proof of work, block interval, difficulty adjustment and issuance are spec
// open issues. Consensus therefore takes the block subsidy from the caller and
// verifies proof of work through an injected oracle. Nothing here decides
// those parameters.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/proof/proof.hpp"
#include "holocron/tree/tree.hpp"
#include "holocron/tx/tx.hpp"

namespace holocron::consensus {

// A single proof-of-work oracle: block headers and mempool stamps share the
// interface, the concrete hash function is injected. HOLO-BC-1, HOLO-TX-6.
class PowOracle {
 public:
  virtual ~PowOracle() = default;
  PowOracle(const PowOracle&) = delete;
  PowOracle& operator=(const PowOracle&) = delete;
  PowOracle(PowOracle&&) = delete;
  PowOracle& operator=(PowOracle&&) = delete;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual core::Result<bool> check(core::ByteView input,
                                                 std::uint32_t difficulty_bits) const = 0;

 protected:
  PowOracle() = default;
};

// Fixed-size block header. The directory document hash is carried but not
// interpreted by consensus (HOLO-NW-7).
struct BlockHeader {
  std::uint16_t version{1};
  std::uint64_t height{0};
  core::FixedBytes<core::kHashBytes> previous{};
  core::FixedBytes<core::kHashBytes> tx_root{};
  core::FixedBytes<core::kHashBytes> coinbase_root{};
  core::FixedBytes<core::kHashBytes> directory_hash{};
  std::uint64_t timestamp{0};
  std::uint32_t difficulty_bits{0};
  std::uint64_t nonce{0};
};

struct Block {
  BlockHeader header;
  std::vector<core::FixedBytes<core::kHashBytes>> coinbase_leaves;
  core::Bytes coinbase_proof;
  std::vector<tx::Transaction> transactions;
  core::Bytes block_proof;  // optional extra evidence (HOLO-PF-6)
};

[[nodiscard]] core::Bytes encode_header(const BlockHeader& header);
[[nodiscard]] core::FixedBytes<core::kHashBytes> block_id(const BlockHeader& header);

// Both roots hash u64_le(count) followed by the entries in the given order,
// including for an empty list. The count prefix is an encoding choice pinned by
// the tests; it keeps the two domains deterministic and distinct.
[[nodiscard]] core::FixedBytes<core::kHashBytes> transaction_root(
    const std::vector<core::FixedBytes<core::kHashBytes>>& txids);
[[nodiscard]] core::FixedBytes<core::kHashBytes> coinbase_root(
    const std::vector<core::FixedBytes<core::kHashBytes>>& leaves);

// Inputs the spec leaves open: the block subsidy comes from the caller, and
// the release window is needed for address-expiry policy at the wallet layer.
struct BlockContext {
  std::uint64_t subsidy{0};
  std::uint64_t current_time{0};  // seconds, for timestamp sanity checks
  std::uint64_t max_timestamp_drift{7'200};
  std::uint64_t max_block_transactions{100'000};
};

struct CoinbaseMaturity {
  std::uint64_t minted_height{0};
  std::vector<core::FixedBytes<core::kHashBytes>> leaves;
};

class ChainState {
 public:
  explicit ChainState(tx::FeePolicy fee_policy = {});

  // Validates and applies one block. All expensive verification is injected.
  // BlockContext carries the open parameters (subsidy, clock, limits).
  // Rejecting leaves the state untouched.
  [[nodiscard]] core::Status apply_block(const Block& block, const BlockContext& context,
                                         const proof::ProofVerifier& proof_verifier,
                                         const proof::CoinbaseVerifier& coinbase_verifier,
                                         const PowOracle& pow);

  [[nodiscard]] std::uint64_t height() const noexcept { return height_; }
  [[nodiscard]] const core::FixedBytes<core::kHashBytes>& tip() const noexcept { return tip_; }
  [[nodiscard]] const tree::NoteTree& note_tree() const noexcept { return tree_; }
  [[nodiscard]] bool is_spent(const core::FixedBytes<core::kHashBytes>& nf) const;
  [[nodiscard]] std::uint64_t base_fee() const noexcept { return base_fee_; }
  [[nodiscard]] std::uint64_t base_fee_for_epoch(std::uint64_t epoch) const;
  [[nodiscard]] const tree::AnchorTracker& anchors() const noexcept { return anchors_; }

  // Test and wallet helpers: the anchor a transaction at this height must use.
  [[nodiscard]] core::Result<core::FixedBytes<core::kHashBytes>> required_anchor() const;

 private:
  [[nodiscard]] core::Status release_matured_coinbase();
  [[nodiscard]] core::Status validate_transactions(const Block& block, std::uint64_t height,
                                                   const proof::ProofVerifier& verifier,
                                                   std::uint64_t& tips_out);
  [[nodiscard]] core::Result<std::uint64_t> anchor_fee(
      const core::FixedBytes<core::kHashBytes>& anchor) const;
  [[nodiscard]] core::Status check_nullifier(
      const core::FixedBytes<core::kHashBytes>& nf,
      std::set<core::FixedBytes<core::kHashBytes>>& block_nullifiers,
      std::vector<core::FixedBytes<core::kHashBytes>>& accepted_nullifiers) const;
  [[nodiscard]] core::Status record_epoch_fullness(std::uint64_t block_bytes);
  [[nodiscard]] core::Status update_epoch_fee(std::uint64_t max_block_transactions);
  [[nodiscard]] core::Status record_anchor_epoch();

  std::uint64_t height_{0};
  core::FixedBytes<core::kHashBytes> tip_{};
  tree::NoteTree tree_;
  tree::AnchorTracker anchors_;
  std::set<core::FixedBytes<core::kHashBytes>> spent_;
  std::deque<CoinbaseMaturity> pending_coinbase_;
  std::map<std::uint64_t, std::uint64_t> epoch_used_bytes_;
  // The fee is fixed once per anchor epoch; the anchor root maps back to the
  // epoch height that recorded it so transactions pay their own epoch's fee.
  std::map<std::uint64_t, std::uint64_t> epoch_base_fees_;
  std::map<core::FixedBytes<core::kHashBytes>, std::uint64_t> anchor_epoch_heights_;
  tx::FeePolicy fee_policy_;
  std::uint64_t base_fee_{core::kBaseFeeFloor};
};

// Mempool: cheap checks first, bounded size, lowest tier evicted first.
// HOLO-TX-5.
class Mempool {
 public:
  explicit Mempool(std::size_t capacity) : capacity_(capacity) {}

  // Verifies the proof-of-work stamp bound to the transaction id before
  // admission (HOLO-TX-6), then runs cheap checks.
  [[nodiscard]] core::Status add(const tx::Transaction& transaction, const tx::PowStamp& stamp,
                                 const PowOracle& oracle, std::uint32_t min_difficulty);

  [[nodiscard]] bool contains(const core::FixedBytes<core::kHashBytes>& txid) const;
  [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
  void remove(const core::FixedBytes<core::kHashBytes>& txid);
  // Deterministic iteration order: highest tier first, then txid.
  [[nodiscard]] std::vector<core::FixedBytes<core::kHashBytes>> order() const;

 private:
  struct Entry {
    tx::Transaction transaction;
    std::uint8_t tier{0};
  };

  [[nodiscard]] std::uint8_t lowest_tier() const;
  void evict_one();

  std::size_t capacity_;
  std::map<core::FixedBytes<core::kHashBytes>, Entry> entries_;
};

}  // namespace holocron::consensus
