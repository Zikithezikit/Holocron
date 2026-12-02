#include "holocron/consensus/consensus.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::consensus {
namespace {

using core::Bytes;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::Result;
using core::Status;

using Hash = FixedBytes<core::kHashBytes>;

constexpr std::uint16_t kBlockVersion = 1;
constexpr std::size_t kHeaderBytes = 286;
static_assert(kHeaderBytes == 2 + 8 + (4 * core::kHashBytes) + 8 + 4 + 8,
              "block header encoding is 286 bytes");

constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint64_t kEpochBlocks = static_cast<std::uint64_t>(core::kAnchorEpochBlocks);
constexpr std::uint64_t kMaturityBlocks = static_cast<std::uint64_t>(core::kCoinbaseMaturityBlocks);
constexpr std::uint64_t kTxBytesPerBlock = static_cast<std::uint64_t>(core::kTxBytes);

template <class T>
Status as_status(const Result<T>& result) {
  return result ? Status::success() : Status{result.code(), result.error().message};
}

ByteView view(const Bytes& bytes) { return ByteView{bytes.data(), bytes.size()}; }

ByteView view(const Hash& hash) { return core::view_of(hash); }

// size_t and uint64_t coincide on the supported platforms; the helper keeps the
// conversion explicit without a cast the compiler rejects as useless.
std::uint64_t to_u64(std::size_t value) { return value; }

Hash hash_parts(core::Tag tag, const Bytes& bytes) { return crypto::sha3_512(tag, view(bytes)); }

Status add_checked(std::uint64_t& total, std::uint64_t amount) {
  if (amount > kMaxU64 - total) {
    return Status{ErrCode::InvalidFee, "block byte count overflow"};
  }
  total += amount;
  return Status::success();
}

Result<std::uint64_t> multiply_checked(std::uint64_t value, std::uint64_t factor) {
  if (factor != 0 && value > kMaxU64 / factor) {
    return Result<std::uint64_t>::err(ErrCode::InvalidFee, "byte count overflow");
  }
  return Result<std::uint64_t>::ok(value * factor);
}

// Actual block size for epoch accounting: every encoded transaction, the
// coinbase leaves and proof, and the optional block proof. The header is not
// part of the capacity placeholder.
Result<std::uint64_t> encoded_block_size(const Block& block) {
  const auto fail = [](const Status& status) {
    return Result<std::uint64_t>::err(status.code(), status.error().message);
  };

  std::uint64_t total = 0;
  for (const tx::Transaction& transaction : block.transactions) {
    const Bytes encoded = transaction.encode();
    const Status status = add_checked(total, to_u64(encoded.size()));
    if (!status) {
      return fail(status);
    }
  }

  const auto leaf_bytes =
      multiply_checked(to_u64(block.coinbase_leaves.size()), to_u64(core::kHashBytes));
  if (!leaf_bytes) {
    return leaf_bytes;
  }
  Status status = add_checked(total, leaf_bytes.value());
  if (!status) {
    return fail(status);
  }
  status = add_checked(total, to_u64(block.coinbase_proof.size()));
  if (!status) {
    return fail(status);
  }
  status = add_checked(total, to_u64(block.block_proof.size()));
  if (!status) {
    return fail(status);
  }
  return Result<std::uint64_t>::ok(total);
}

}  // namespace

// HOLO-BC-1: version, height, four hashes, timestamp, difficulty and nonce, all
// little-endian. The fixed width is part of the block id preimage.
Bytes encode_header(const BlockHeader& header) {
  core::Writer writer;
  writer.u16(header.version);
  writer.u64(header.height);
  writer.bytes(view(header.previous));
  writer.bytes(view(header.tx_root));
  writer.bytes(view(header.coinbase_root));
  writer.bytes(view(header.directory_hash));
  writer.u64(header.timestamp);
  writer.u32(header.difficulty_bits);
  writer.u64(header.nonce);
  return writer.take();
}

// HOLO-BC-1: block ids bind the whole encoded header under the block tag.
Hash block_id(const BlockHeader& header) {
  return hash_parts(core::Tag::Block, encode_header(header));
}

// HOLO-BC-4: u64_le(count) || txids in block order. Hashing the count as well
// makes the empty list a distinct, deterministic preimage.
Hash transaction_root(const std::vector<Hash>& txids) {
  core::Writer writer;
  writer.u64(to_u64(txids.size()));
  for (const Hash& txid : txids) {
    writer.bytes(view(txid));
  }
  return hash_parts(core::Tag::TxRoot, writer.take());
}

// HOLO-BC-2: u64_le(count) || coinbase leaves in mint order. The count is
// included for the same reason as in transaction_root, including when empty.
Hash coinbase_root(const std::vector<Hash>& leaves) {
  core::Writer writer;
  writer.u64(to_u64(leaves.size()));
  for (const Hash& leaf : leaves) {
    writer.bytes(view(leaf));
  }
  return hash_parts(core::Tag::CoinbaseRoot, writer.take());
}

ChainState::ChainState(tx::FeePolicy fee_policy)
    : fee_policy_(fee_policy), base_fee_(fee_policy.floor) {
  epoch_base_fees_[0] = fee_policy_.floor;
}

bool ChainState::is_spent(const Hash& nf) const { return spent_.contains(nf); }

std::uint64_t ChainState::base_fee_for_epoch(std::uint64_t epoch) const {
  const auto it = epoch_base_fees_.find(epoch);
  if (it != epoch_base_fees_.end()) {
    return it->second;
  }
  if (epoch > height_) {
    return base_fee_;
  }
  return fee_policy_.floor;
}

// HOLO-TR-3: wallets use the most recent eligible anchor; a transaction built
// now would be mined at the next height.
Result<Hash> ChainState::required_anchor() const {
  if (height_ == kMaxU64) {
    return Result<Hash>::err(core::ErrCode::NotFound, "no next height");
  }
  return anchors_.most_recent_eligible(height_ + 1);
}

Result<std::uint64_t> ChainState::anchor_fee(const Hash& anchor) const {
  const auto epoch = anchor_epoch_heights_.find(anchor);
  if (epoch == anchor_epoch_heights_.end()) {
    return Result<std::uint64_t>::err(ErrCode::InvalidAnchor, "anchor root was not recorded");
  }
  const auto fee = epoch_base_fees_.find(epoch->second);
  if (fee == epoch_base_fees_.end()) {
    return Result<std::uint64_t>::err(ErrCode::InvalidState, "missing anchor epoch fee");
  }
  return Result<std::uint64_t>::ok(fee->second);
}

// HOLO-BC-4: a nullifier may appear once per chain and once per block. Nothing
// is committed until every transaction in the block has passed.
Status ChainState::check_nullifier(const Hash& nf, std::set<Hash>& block_nullifiers,
                                   std::vector<Hash>& accepted_nullifiers) const {
  if (spent_.contains(nf)) {
    return Status{ErrCode::AlreadySpent, "nullifier already spent"};
  }
  if (block_nullifiers.contains(nf)) {
    return Status{ErrCode::Duplicate, "nullifier repeated in block"};
  }
  block_nullifiers.insert(nf);
  accepted_nullifiers.push_back(nf);
  return Status::success();
}

// HOLO-BC-3: coinbase leaves enter before the block's transactions at minted +
// 100, in mint order. The subtraction avoids overflowing minted_height + 100.
Status ChainState::release_matured_coinbase() {
  while (!pending_coinbase_.empty()) {
    const CoinbaseMaturity& entry = pending_coinbase_.front();
    if (entry.minted_height > height_ || height_ - entry.minted_height < kMaturityBlocks) {
      break;
    }
    for (const Hash& leaf : entry.leaves) {
      tree_.append(leaf);
    }
    pending_coinbase_.pop_front();
  }
  return Status::success();
}

// HOLO-BC-6: an epoch owns the blocks whose height floors to that epoch. Block
// 32 belongs to epoch 32, not to epoch 0.
Status ChainState::record_epoch_fullness(std::uint64_t block_bytes) {
  const std::uint64_t epoch = height_ - (height_ % kEpochBlocks);
  std::uint64_t& used = epoch_used_bytes_[epoch];
  return add_checked(used, block_bytes);
}

// HOLO-BC-6: block size is spec-open, so capacity uses max(1, transaction
// limit) * fixed transaction size * 32 blocks as a documented placeholder, not
// a new protocol parameter.
Status ChainState::update_epoch_fee(std::uint64_t max_block_transactions) {
  if (height_ == 0 || height_ % kEpochBlocks != 0) {
    return Status::success();
  }

  const std::uint64_t per_block = kTxBytesPerBlock * kEpochBlocks;
  const std::uint64_t transaction_limit = max_block_transactions == 0 ? 1 : max_block_transactions;
  const auto capacity = multiply_checked(transaction_limit, per_block);
  if (!capacity) {
    return as_status(capacity);
  }

  const std::uint64_t previous_epoch = height_ - kEpochBlocks;
  std::uint64_t used = 0;
  const auto it = epoch_used_bytes_.find(previous_epoch);
  if (it != epoch_used_bytes_.end()) {
    used = it->second;
  }
  const auto next = tx::next_base_fee(base_fee_, used, capacity.value(), fee_policy_);
  if (!next) {
    return as_status(next);
  }
  epoch_base_fees_[height_] = next.value();
  base_fee_ = next.value();
  return Status::success();
}

// HOLO-TR-2: the end-of-block tree root is recorded at every epoch boundary.
// A duplicate or out-of-order record is a state error, never a silent overwrite.
Status ChainState::record_anchor_epoch() {
  if (height_ % kEpochBlocks != 0) {
    return Status::success();
  }
  const Hash root = tree_.root();
  const Status recorded = anchors_.record(height_, root);
  if (!recorded) {
    return Status{ErrCode::InvalidState, recorded.error().message};
  }
  if (!epoch_base_fees_.contains(height_)) {
    return Status{ErrCode::InvalidState, "missing fee for anchor epoch"};
  }
  // Equal roots can occur when no leaves were added; the most recent epoch
  // owning a root determines its fee.
  anchor_epoch_heights_.insert_or_assign(root, height_);
  return Status::success();
}

// HOLO-BC-4, HOLO-BC-6, HOLO-TR-2/3: verify all transactions against the
// staged tree and spent set, then commit nullifiers in one step.
Status ChainState::validate_transactions(const Block& block, std::uint64_t height,
                                         const proof::ProofVerifier& verifier,
                                         std::uint64_t& tips_out) {
  std::set<Hash> block_nullifiers;
  std::vector<Hash> accepted_nullifiers;
  tips_out = 0;

  for (const tx::Transaction& transaction : block.transactions) {
    const tx::PublicInputs& inputs = transaction.public_inputs();
    Status status = tx::check_cheap(inputs);
    if (!status) {
      return status;
    }

    // Any of the two most recent eligible anchors is consensus-valid; the
    // wallet's most-recent rule is not imposed here.
    if (!anchors_.is_eligible(inputs.anchor, height)) {
      return Status{ErrCode::InvalidAnchor, "anchor is not eligible at this height"};
    }

    status = check_nullifier(inputs.nf1, block_nullifiers, accepted_nullifiers);
    if (!status) {
      return status;
    }
    status = check_nullifier(inputs.nf2, block_nullifiers, accepted_nullifiers);
    if (!status) {
      return status;
    }

    const auto base_fee = anchor_fee(inputs.anchor);
    if (!base_fee) {
      return Status{base_fee.code(), base_fee.error().message};
    }
    const auto fee = tx::transaction_fee(base_fee.value(), inputs.tier);
    if (!fee) {
      return Status{ErrCode::InvalidFee, fee.error().message};
    }

    const proof::Statement statement{.anchor = inputs.anchor,
                                     .nf1 = inputs.nf1,
                                     .nf2 = inputs.nf2,
                                     .leaf1 = inputs.leaf1,
                                     .leaf2 = inputs.leaf2,
                                     .sighash = tx::sighash(inputs),
                                     .fee = fee.value()};
    status = verifier.verify(statement, transaction.proof());
    if (!status) {
      return status;  // HOLO-PF-1: propagate verifier failures unchanged.
    }

    const auto tip = tx::tip_units(inputs.tier);
    if (!tip) {
      return as_status(tip);
    }
    if (tip.value() > kMaxU64 - tips_out) {
      return Status{ErrCode::InvalidFee, "tip total overflow"};
    }
    tips_out += tip.value();

    // Dummy outputs are still commitments and still enter the tree.
    tree_.append(inputs.leaf1);
    tree_.append(inputs.leaf2);
  }

  for (const Hash& nf : accepted_nullifiers) {
    spent_.insert(nf);
  }
  return Status::success();
}

Status ChainState::apply_block(const Block& block, const BlockContext& context,
                               const proof::ProofVerifier& proof_verifier,
                               const proof::CoinbaseVerifier& coinbase_verifier,
                               const PowOracle& pow) {
  // HOLO-BC-1: reject cheap structural faults before any expensive work.
  if (block.header.version != kBlockVersion) {
    return Status{ErrCode::InvalidVersion, "unsupported block version"};
  }
  if (height_ == kMaxU64 || block.header.height != height_ + 1) {
    return Status{ErrCode::InvalidArgument, "block height must be the next height"};
  }
  if (!core::bytes_equal(view(block.header.previous), view(tip_))) {
    return Status{ErrCode::InvalidState, "previous block does not match the tip"};
  }
  if (to_u64(block.transactions.size()) > context.max_block_transactions) {
    return Status{ErrCode::PolicyRejection, "too many transactions"};
  }
  const std::uint64_t max_time = context.current_time > kMaxU64 - context.max_timestamp_drift
                                     ? kMaxU64
                                     : context.current_time + context.max_timestamp_drift;
  if (block.header.timestamp > max_time) {
    return Status{ErrCode::InvalidArgument, "timestamp is too far in the future"};
  }

  std::vector<Hash> txids;
  txids.reserve(block.transactions.size());
  for (const tx::Transaction& transaction : block.transactions) {
    txids.push_back(transaction.id());
  }
  if (!core::bytes_equal(view(block.header.tx_root), view(transaction_root(txids)))) {
    return Status{ErrCode::InvalidState, "transaction root mismatch"};
  }
  if (!core::bytes_equal(view(block.header.coinbase_root),
                         view(coinbase_root(block.coinbase_leaves)))) {
    return Status{ErrCode::InvalidState, "coinbase root mismatch"};
  }

  const Hash id = block_id(block.header);
  const auto pow_result = pow.check(id, block.header.difficulty_bits);  // HOLO-BC-1.
  if (!pow_result) {
    return Status{pow_result.code(), pow_result.error().message};
  }
  if (!pow_result.value()) {
    return Status{ErrCode::InvalidPow, "block proof of work failed"};
  }

  // HOLO-BC-4: a block proof would have to be verified in addition to every
  // transaction proof. No backend exists, so a present proof fails closed.
  if (!block.block_proof.empty()) {
    return Status{ErrCode::Unsupported, "block proof verification is unavailable"};
  }

  const auto block_bytes = encoded_block_size(block);
  if (!block_bytes) {
    return as_status(block_bytes);
  }

  // Everything below mutates a staging copy only; the live state changes on
  // success alone.
  ChainState staged = *this;
  staged.height_ = block.header.height;
  staged.tip_ = id;

  Status status = staged.record_epoch_fullness(block_bytes.value());
  if (!status) {
    return status;
  }
  status = staged.update_epoch_fee(context.max_block_transactions);
  if (!status) {
    return status;
  }
  status = staged.release_matured_coinbase();
  if (!status) {
    return status;
  }

  std::uint64_t tips = 0;
  status = staged.validate_transactions(block, staged.height_, proof_verifier, tips);
  if (!status) {
    return status;
  }

  // HOLO-BC-5: the verifier's subsidy argument is the total minted amount.
  // Its fixed interface has no separate tips parameter, so the block tips are
  // folded into it; base fees are burned and never appear here.
  if (context.subsidy > kMaxU64 - tips) {
    return Status{ErrCode::InvalidFee, "subsidy plus tips overflow"};
  }
  const std::uint64_t minted = context.subsidy + tips;
  status = coinbase_verifier.verify(staged.height_, minted, block.coinbase_leaves,
                                    view(block.coinbase_proof));
  if (!status) {
    return status;
  }
  staged.pending_coinbase_.push_back(
      CoinbaseMaturity{.minted_height = staged.height_, .leaves = block.coinbase_leaves});

  status = staged.record_anchor_epoch();
  if (!status) {
    return status;
  }

  *this = std::move(staged);
  return Status::success();
}

Status Mempool::add(const tx::Transaction& transaction, const tx::PowStamp& stamp,
                    const PowOracle& oracle, std::uint32_t min_difficulty) {
  if (capacity_ == 0) {
    return Status{ErrCode::PolicyRejection, "mempool capacity is zero"};
  }
  const Hash txid = transaction.id();

  // HOLO-TX-6: bind the stamp to this exact transaction before cheap checks.
  if (stamp.difficulty_bits < min_difficulty) {
    return Status{ErrCode::InvalidPow, "stamp difficulty is below the minimum"};
  }
  const auto pow_result = oracle.check(tx::stamp_input(stamp, txid), stamp.difficulty_bits);
  if (!pow_result) {
    return Status{pow_result.code(), pow_result.error().message};
  }
  if (!pow_result.value()) {
    return Status{ErrCode::InvalidPow, "stamp proof of work failed"};
  }

  const Status cheap = tx::check_cheap(transaction.public_inputs());  // HOLO-TX-5.
  if (!cheap) {
    return cheap;
  }
  if (entries_.contains(txid)) {
    return Status{ErrCode::Duplicate, "transaction is already in the mempool"};
  }

  const std::uint8_t tier = transaction.public_inputs().tier;
  if (entries_.size() >= capacity_) {
    if (tier <= lowest_tier()) {
      return Status{ErrCode::PolicyRejection, "lower or equal tier than the cheapest entry"};
    }
    evict_one();  // HOLO-TX-5: exactly one lowest-tier entry leaves.
  }
  entries_.emplace(txid, Entry{.transaction = transaction, .tier = tier});
  return Status::success();
}

std::uint8_t Mempool::lowest_tier() const {
  std::uint8_t lowest = std::numeric_limits<std::uint8_t>::max();
  for (const auto& entry : entries_) {
    lowest = std::min(entry.second.tier, lowest);
  }
  return lowest;
}

void Mempool::evict_one() {
  if (entries_.empty()) {
    return;
  }
  auto victim = entries_.begin();
  for (auto it = entries_.begin(); it != entries_.end(); ++it) {
    if (it->second.tier < victim->second.tier) {
      victim = it;
    }
  }
  entries_.erase(victim);  // Map order breaks ties by ascending txid.
}

bool Mempool::contains(const Hash& txid) const { return entries_.contains(txid); }

void Mempool::remove(const Hash& txid) { entries_.erase(txid); }

std::vector<Hash> Mempool::order() const {
  std::vector<std::pair<std::uint8_t, Hash>> ranked;
  ranked.reserve(entries_.size());
  for (const auto& entry : entries_) {
    ranked.emplace_back(entry.second.tier, entry.first);
  }
  std::sort(ranked.begin(), ranked.end(), [](const auto& left, const auto& right) {
    if (left.first != right.first) {
      return left.first > right.first;
    }
    return left.second < right.second;
  });

  std::vector<Hash> ordered;
  ordered.reserve(ranked.size());
  for (const auto& entry : ranked) {
    ordered.push_back(entry.second);
  }
  return ordered;
}

}  // namespace holocron::consensus
