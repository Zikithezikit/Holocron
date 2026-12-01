#include "holocron/tx/tx.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::tx {
namespace {

using core::Bytes;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::kHashBytes;
using core::Result;
using core::Status;

constexpr std::uint64_t kFeeScale = 10'000;
constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();

// version || anchor || nf_1 || nf_2 || leaf_1 || leaf_2 || tier.
// HOLO-TX-1, HOLO-TX-2.
void write_public_inputs(core::Writer& writer, const PublicInputs& inputs) {
  writer.u16(inputs.version);
  writer.bytes(core::view_of(inputs.anchor));
  writer.bytes(core::view_of(inputs.nf1));
  writer.bytes(core::view_of(inputs.nf2));
  writer.bytes(core::view_of(inputs.leaf1));
  writer.bytes(core::view_of(inputs.leaf2));
  writer.u8(inputs.tier);
}

Result<FixedBytes<kHashBytes>> read_hash(core::Reader& reader) {
  const auto raw = reader.take(kHashBytes);
  if (!raw) {
    return Result<FixedBytes<kHashBytes>>::err(ErrCode::InvalidSize, "truncated transaction");
  }
  FixedBytes<kHashBytes> out{};
  std::copy(raw.value().begin(), raw.value().end(), out.begin());
  return Result<FixedBytes<kHashBytes>>::ok(out);
}

// floor(value * numerator / denominator), rejecting a result that does not fit.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Result<std::uint64_t> scaled_share(std::uint64_t value, std::uint64_t numerator,
                                   std::uint64_t denominator) {
  if (denominator == 0) {
    return Result<std::uint64_t>::err(ErrCode::InvalidArgument, "zero denominator");
  }
  const std::uint64_t whole = value / denominator;
  const std::uint64_t remainder = value % denominator;
  if (numerator != 0 && whole > kMaxU64 / numerator) {
    return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
  }
  const std::uint64_t high = whole * numerator;
  if (numerator != 0 && remainder > kMaxU64 / numerator) {
    return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
  }
  const std::uint64_t low = (remainder * numerator) / denominator;
  if (high > kMaxU64 - low) {
    return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
  }
  return Result<std::uint64_t>::ok(high + low);
}

// Change in basis points for a load of `magnitude` bytes away from `target`,
// saturating at max_change_bps. HOLO-BC-6.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::uint64_t change_bps(std::uint64_t magnitude, std::uint64_t target,
                         std::uint32_t max_change_bps) {
  const std::uint64_t limit = max_change_bps;
  if (target == 0 || magnitude >= target) {
    return limit;
  }
  if (limit == 0) {
    return 0;
  }
  if (magnitude <= kMaxU64 / limit) {
    const std::uint64_t delta = (magnitude * limit) / target;
    return delta > limit ? limit : delta;
  }
  // The product would overflow; the ratio is below one, so the result stays at
  // most one unit away from the exact floor and is clamped below.
  const long double scaled = static_cast<long double>(magnitude) * static_cast<long double>(limit) /
                             static_cast<long double>(target);
  const auto delta = static_cast<std::uint64_t>(scaled);
  return delta > limit ? limit : delta;
}

}  // namespace

// HOLO-TX-1, HOLO-TX-2.
Result<Transaction> Transaction::parse(ByteView bytes) {
  if (bytes.size() != core::kTxBytes) {
    return Result<Transaction>::err(ErrCode::InvalidSize, "transaction must be kTxBytes");
  }

  core::Reader reader{bytes};
  const auto version = reader.u16();
  if (!version) {
    return Result<Transaction>::err(ErrCode::InvalidSize, "truncated transaction");
  }
  const auto anchor = read_hash(reader);
  const auto nf1 = read_hash(reader);
  const auto nf2 = read_hash(reader);
  const auto leaf1 = read_hash(reader);
  const auto leaf2 = read_hash(reader);
  const auto tier = reader.u8();
  const auto proof = reader.take(core::kTxProofBytes);
  if (!anchor || !nf1 || !nf2 || !leaf1 || !leaf2 || !tier || !proof) {
    return Result<Transaction>::err(ErrCode::InvalidSize, "truncated transaction");
  }
  if (version.value() != core::kTxVersion) {
    return Result<Transaction>::err(ErrCode::InvalidVersion, "unsupported transaction version");
  }

  Transaction out;
  out.inputs_ = PublicInputs{.version = version.value(),
                             .anchor = anchor.value(),
                             .nf1 = nf1.value(),
                             .nf2 = nf2.value(),
                             .leaf1 = leaf1.value(),
                             .leaf2 = leaf2.value(),
                             .tier = tier.value()};
  out.proof_ = core::copy_bytes(proof.value());
  return Result<Transaction>::ok(out);
}

// HOLO-TX-1, HOLO-TX-2.
Result<Transaction> Transaction::build(const PublicInputs& inputs, ByteView proof) {
  if (proof.size() != core::kTxProofBytes) {
    return Result<Transaction>::err(ErrCode::InvalidSize, "proof must be kTxProofBytes");
  }
  if (inputs.version != core::kTxVersion) {
    return Result<Transaction>::err(ErrCode::InvalidVersion, "unsupported transaction version");
  }
  if (!is_valid_tier(inputs.tier)) {
    return Result<Transaction>::err(ErrCode::InvalidTier, "undefined tip tier");
  }
  if (core::bytes_equal(core::view_of(inputs.nf1), core::view_of(inputs.nf2))) {
    return Result<Transaction>::err(ErrCode::InvalidNullifier, "duplicate nullifier");
  }

  Transaction out;
  out.inputs_ = inputs;
  out.proof_ = core::copy_bytes(proof);
  return Result<Transaction>::ok(out);
}

// HOLO-TX-1, HOLO-TX-2.
Bytes Transaction::encode() const {
  core::Writer writer;
  write_public_inputs(writer, inputs_);
  const std::size_t proof_size =
      proof_.size() < core::kTxProofBytes ? proof_.size() : core::kTxProofBytes;
  writer.bytes(ByteView{proof_.data(), proof_size});
  writer.zeros(core::kTxProofBytes - proof_size);
  return writer.take();
}

// HOLO-TX-1, HOLO-TX-2.
FixedBytes<kHashBytes> Transaction::id() const {
  const Bytes encoded = encode();
  return crypto::sha3_512(core::Tag::Txid, ByteView{encoded.data(), encoded.size()});
}

// HOLO-NC-5.
FixedBytes<kHashBytes> sighash(const PublicInputs& inputs) {
  core::Writer writer;
  write_public_inputs(writer, inputs);
  return crypto::sha3_512(core::Tag::Sighash, ByteView{writer.data().data(), writer.data().size()});
}

// HOLO-TX-3.
bool is_valid_tier(std::uint8_t tier) noexcept { return tier <= 3; }

// HOLO-TX-3.
Result<std::uint64_t> tip_units(std::uint8_t tier) {
  if (!is_valid_tier(tier) || tier >= core::kTipUnits.size()) {
    return Result<std::uint64_t>::err(ErrCode::InvalidTier, "undefined tip tier");
  }
  return Result<std::uint64_t>::ok(core::kTipUnits.at(tier));
}

// HOLO-TX-3.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Result<std::uint64_t> transaction_fee(std::uint64_t base_fee, std::uint8_t tier) {
  const auto tip = tip_units(tier);
  if (!tip) {
    return tip;
  }
  if (base_fee > kMaxU64 - tip.value()) {
    return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
  }
  return Result<std::uint64_t>::ok(base_fee + tip.value());
}

// HOLO-TX-4, HOLO-TX-5.
Status check_cheap(const PublicInputs& inputs) {
  if (inputs.version != core::kTxVersion) {
    return core::fail(ErrCode::InvalidVersion, "unsupported transaction version");
  }
  if (!is_valid_tier(inputs.tier)) {
    return core::fail(ErrCode::InvalidTier, "undefined tip tier");
  }
  if (core::bytes_equal(core::view_of(inputs.nf1), core::view_of(inputs.nf2))) {
    return core::fail(ErrCode::InvalidNullifier, "duplicate nullifier");
  }
  return Status::success();
}

// HOLO-BC-6.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Result<std::uint64_t> next_base_fee(std::uint64_t previous, std::uint64_t used_bytes,
                                    std::uint64_t capacity_bytes, const FeePolicy& policy) {
  if (capacity_bytes == 0) {
    return Result<std::uint64_t>::err(ErrCode::InvalidArgument, "zero capacity");
  }

  const std::uint64_t target = capacity_bytes / 2;
  if (used_bytes == target) {
    return Result<std::uint64_t>::ok(previous < policy.floor ? policy.floor : previous);
  }

  const bool rising = used_bytes >= target;
  std::uint64_t delta_bps = 0;
  if (target == 0) {
    delta_bps = policy.max_change_bps;
  } else {
    const std::uint64_t magnitude =
        used_bytes >= target ? used_bytes - target : target - used_bytes;
    delta_bps = change_bps(magnitude, target, policy.max_change_bps);
  }

  std::uint64_t next = previous;
  if (rising) {
    const auto scaled = scaled_share(previous, kFeeScale + delta_bps, kFeeScale);
    if (!scaled) {
      return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
    }
    next = scaled.value();
  } else if (delta_bps >= kFeeScale) {
    next = 0;
  } else {
    const auto scaled = scaled_share(previous, kFeeScale - delta_bps, kFeeScale);
    if (!scaled) {
      return Result<std::uint64_t>::err(ErrCode::OutOfRange, "fee overflow");
    }
    next = scaled.value();
  }

  return Result<std::uint64_t>::ok(next < policy.floor ? policy.floor : next);
}

// HOLO-TX-6.
FixedBytes<kHashBytes> stamp_input(const PowStamp& stamp, const FixedBytes<kHashBytes>& txid) {
  core::Writer writer;
  writer.u64(stamp.nonce);
  writer.u32(stamp.difficulty_bits);
  return crypto::sha3_512(core::Tag::Stamp, {ByteView{txid.data(), txid.size()},
                                             ByteView{writer.data().data(), writer.data().size()}});
}

}  // namespace holocron::tx
