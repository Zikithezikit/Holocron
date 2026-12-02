#pragma once
// Spec: Transaction format (HOLO-TX-*). Every transaction is two inputs and
// two outputs, with a fixed byte length per version.

#include <cstddef>
#include <cstdint>
#include <span>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::tx {

// Public inputs: version || anchor || nf_1 || nf_2 || leaf_1 || leaf_2 || tier.
struct PublicInputs {
  std::uint16_t version{core::kTxVersion};
  core::FixedBytes<core::kHashBytes> anchor{};
  core::FixedBytes<core::kHashBytes> nf1{};
  core::FixedBytes<core::kHashBytes> nf2{};
  core::FixedBytes<core::kHashBytes> leaf1{};
  core::FixedBytes<core::kHashBytes> leaf2{};
  std::uint8_t tier{0};
};

static_assert(core::kTxPublicInputBytes == 2 + (5 * core::kHashBytes) + 1);

class Transaction {
 public:
  Transaction() = default;

  // Parses exactly kTxBytes; shorter, longer or wrong-version input fails.
  // HOLO-TX-1, HOLO-TX-2.
  [[nodiscard]] static core::Result<Transaction> parse(core::ByteView bytes);

  [[nodiscard]] static core::Result<Transaction> build(const PublicInputs& inputs,
                                                       core::ByteView proof);

  [[nodiscard]] core::Bytes encode() const;
  [[nodiscard]] const PublicInputs& public_inputs() const noexcept { return inputs_; }
  [[nodiscard]] core::ByteView proof() const noexcept { return proof_; }
  [[nodiscard]] core::FixedBytes<core::kHashBytes> id() const;

 private:
  PublicInputs inputs_;
  core::Bytes proof_;
};

// sighash = H512(tag("sighash") || version || anchor || nf_1 || nf_2 ||
//                leaf_1 || leaf_2 || tier). HOLO-NC-5.
[[nodiscard]] core::FixedBytes<core::kHashBytes> sighash(const PublicInputs& inputs);

// Tip tiers are fixed by the protocol: 0, 1, 2 or 4 units. HOLO-TX-3.
[[nodiscard]] bool is_valid_tier(std::uint8_t tier) noexcept;
[[nodiscard]] core::Result<std::uint64_t> tip_units(std::uint8_t tier);

// fee = base_fee(anchor) + tip(tier). Fee units are a per-version constant.
[[nodiscard]] core::Result<std::uint64_t> transaction_fee(std::uint64_t base_fee,
                                                          std::uint8_t tier);

// Cheap checks in the required order: version, tip tier, nf_1 != nf_2
// (HOLO-TX-4, HOLO-TX-5). Anchor eligibility and the spent set live in tree
// and consensus.
[[nodiscard]] core::Status check_cheap(const PublicInputs& inputs);

// Fee policy. The 12.5% cap and the floor are per-version constants; the fee
// unit itself is a spec open issue, so the policy carries its own floor.
struct FeePolicy {
  std::uint64_t floor{core::kBaseFeeFloor};
  std::uint32_t max_change_bps{core::kBaseFeeChangeBps};
};

// EIP-1559-style update: rises when the previous epoch was more than half
// full, falls when less, by at most max_change_bps. HOLO-BC-6.
[[nodiscard]] core::Result<std::uint64_t> next_base_fee(std::uint64_t previous,
                                                        std::uint64_t used_bytes,
                                                        std::uint64_t capacity_bytes,
                                                        const FeePolicy& policy);

// A transaction proof-of-work stamp bound to the transaction hash. The
// concrete function is a spec open issue; consensus injects a verifier.
struct PowStamp {
  std::uint64_t nonce{0};
  std::uint32_t difficulty_bits{0};
};

[[nodiscard]] core::FixedBytes<core::kHashBytes> stamp_input(
    const PowStamp& stamp, const core::FixedBytes<core::kHashBytes>& txid);

}  // namespace holocron::tx
