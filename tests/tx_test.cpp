// Tests for the transaction format (HOLO-TX-*) and the fee policy (HOLO-BC-6).
#include "holocron/tx/tx.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace crypto = holocron::crypto;
namespace tx = holocron::tx;

using Hash = core::FixedBytes<core::kHashBytes>;

core::ByteView view(const core::Bytes& bytes) { return core::ByteView{bytes.data(), bytes.size()}; }

core::ByteView view(const Hash& hash) { return core::view_of(hash); }

bool hash_equal(const Hash& a, const Hash& b) { return core::bytes_equal(view(a), view(b)); }

Hash make_hash(std::uint8_t seed) {
  Hash out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    const std::size_t value = (static_cast<std::size_t>(seed) + i) & 0xFFU;
    out.at(i) = static_cast<core::Byte>(value);
  }
  return out;
}

core::Bytes make_proof(std::uint8_t seed) {
  return {core::kTxProofBytes, static_cast<core::Byte>(seed)};
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
tx::PublicInputs make_inputs(std::uint8_t seed, std::uint8_t tier) {
  tx::PublicInputs inputs;
  inputs.version = core::kTxVersion;
  inputs.anchor = make_hash(seed);
  inputs.nf1 = make_hash(static_cast<std::uint8_t>(seed + 10));
  inputs.nf2 = make_hash(static_cast<std::uint8_t>(seed + 20));
  inputs.leaf1 = make_hash(static_cast<std::uint8_t>(seed + 30));
  inputs.leaf2 = make_hash(static_cast<std::uint8_t>(seed + 40));
  inputs.tier = tier;
  return inputs;
}

core::Bytes encode_for(const tx::PublicInputs& inputs, const core::Bytes& proof) {
  return tx::Transaction::build(inputs, view(proof)).value().encode();
}

void test_build_parse_roundtrip() {
  CHECK_EQ(tx::Transaction{}.encode().size(), core::kTxBytes);
  const auto inputs = make_inputs(1, 2);
  const auto proof = make_proof(0x5A);
  const auto built = tx::Transaction::build(inputs, view(proof));
  CHECK(built.ok());
  if (!built) {
    return;
  }

  const core::Bytes encoded = built.value().encode();
  CHECK_EQ(encoded.size(), core::kTxBytes);
  CHECK_HEX(core::to_hex(core::ByteView{encoded.data(), 2}), std::string("0100"));

  const auto parsed = tx::Transaction::parse(view(encoded));
  CHECK(parsed.ok());
  if (!parsed) {
    return;
  }
  const tx::PublicInputs& got = parsed.value().public_inputs();
  CHECK_EQ(got.version, inputs.version);
  CHECK(hash_equal(got.anchor, inputs.anchor));
  CHECK(hash_equal(got.nf1, inputs.nf1));
  CHECK(hash_equal(got.nf2, inputs.nf2));
  CHECK(hash_equal(got.leaf1, inputs.leaf1));
  CHECK(hash_equal(got.leaf2, inputs.leaf2));
  CHECK_EQ(got.tier, inputs.tier);
  CHECK_EQ(parsed.value().proof().size(), core::kTxProofBytes);
  CHECK(core::bytes_equal(parsed.value().proof(), view(proof)));
  CHECK_EQ(parsed.value().encode(), encoded);
}

void test_parse_rejects_bad_size() {
  const auto encoded = encode_for(make_inputs(1, 0), make_proof(0x11));

  core::Bytes shorter(encoded);
  shorter.pop_back();
  CHECK_EQ(tx::Transaction::parse(view(shorter)).error().code, core::ErrCode::InvalidSize);

  core::Bytes longer(encoded);
  longer.push_back(core::Byte{0});
  CHECK_EQ(tx::Transaction::parse(view(longer)).error().code, core::ErrCode::InvalidSize);

  CHECK_EQ(tx::Transaction::parse(core::ByteView{}).error().code, core::ErrCode::InvalidSize);
}

void test_parse_rejects_bad_version() {
  core::Bytes encoded = encode_for(make_inputs(1, 0), make_proof(0x11));
  encoded[0] = core::Byte{0x02};
  encoded[1] = core::Byte{0x00};
  CHECK_EQ(tx::Transaction::parse(view(encoded)).error().code, core::ErrCode::InvalidVersion);
}

void test_build_validation() {
  const auto inputs = make_inputs(1, 0);

  core::Bytes short_proof = make_proof(0x22);
  short_proof.pop_back();
  CHECK_EQ(tx::Transaction::build(inputs, view(short_proof)).error().code,
           core::ErrCode::InvalidSize);

  core::Bytes long_proof = make_proof(0x22);
  long_proof.push_back(core::Byte{0});
  CHECK_EQ(tx::Transaction::build(inputs, view(long_proof)).error().code,
           core::ErrCode::InvalidSize);

  auto bad_version = inputs;
  bad_version.version = static_cast<std::uint16_t>(core::kTxVersion + 1);
  CHECK_EQ(tx::Transaction::build(bad_version, view(make_proof(0x22))).error().code,
           core::ErrCode::InvalidVersion);

  for (const std::uint8_t tier : {std::uint8_t{4}, std::uint8_t{5}, std::uint8_t{255}}) {
    auto bad_tier = inputs;
    bad_tier.tier = tier;
    CHECK_EQ(tx::Transaction::build(bad_tier, view(make_proof(0x22))).error().code,
             core::ErrCode::InvalidTier);
  }

  auto duplicate = inputs;
  duplicate.nf2 = duplicate.nf1;
  CHECK_EQ(tx::Transaction::build(duplicate, view(make_proof(0x22))).error().code,
           core::ErrCode::InvalidNullifier);

  CHECK(tx::Transaction::build(inputs, view(make_proof(0x22))).ok());
}

void test_check_cheap_order_and_results() {
  const auto inputs = make_inputs(1, 0);
  CHECK(tx::check_cheap(inputs).ok());

  auto bad_version = inputs;
  bad_version.version = static_cast<std::uint16_t>(core::kTxVersion + 1);
  CHECK_EQ(tx::check_cheap(bad_version).error().code, core::ErrCode::InvalidVersion);

  auto bad_tier = inputs;
  bad_tier.tier = 4;
  CHECK_EQ(tx::check_cheap(bad_tier).error().code, core::ErrCode::InvalidTier);

  auto duplicate = inputs;
  duplicate.nf2 = duplicate.nf1;
  CHECK_EQ(tx::check_cheap(duplicate).error().code, core::ErrCode::InvalidNullifier);

  // Version is checked before tier, and tier before the nullifiers.
  auto version_and_tier = bad_version;
  version_and_tier.tier = 4;
  CHECK_EQ(tx::check_cheap(version_and_tier).error().code, core::ErrCode::InvalidVersion);

  auto tier_and_nullifier = bad_tier;
  tier_and_nullifier.nf2 = tier_and_nullifier.nf1;
  CHECK_EQ(tx::check_cheap(tier_and_nullifier).error().code, core::ErrCode::InvalidTier);
}

void test_sighash_deterministic_and_sensitive() {
  const auto inputs = make_inputs(3, 1);
  const Hash base = tx::sighash(inputs);
  CHECK(hash_equal(base, tx::sighash(inputs)));

  auto changed = inputs;
  changed.version = static_cast<std::uint16_t>(core::kTxVersion + 1);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.anchor = make_hash(99);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.nf1 = make_hash(98);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.nf2 = make_hash(97);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.leaf1 = make_hash(96);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.leaf2 = make_hash(95);
  CHECK(!hash_equal(base, tx::sighash(changed)));

  changed = inputs;
  changed.tier = 2;
  CHECK(!hash_equal(base, tx::sighash(changed)));
}

void test_transaction_id() {
  const auto inputs = make_inputs(4, 0);
  const auto first = tx::Transaction::build(inputs, view(make_proof(0x33)));
  const auto second = tx::Transaction::build(inputs, view(make_proof(0x44)));
  CHECK(first.ok() && second.ok());
  if (!(first && second)) {
    return;
  }
  const Hash id = first.value().id();
  CHECK(hash_equal(id, first.value().id()));
  CHECK(!hash_equal(id, second.value().id()));

  const core::Bytes encoded = first.value().encode();
  const auto parsed = tx::Transaction::parse(view(encoded));
  CHECK(parsed.ok());
  if (parsed) {
    CHECK(hash_equal(id, parsed.value().id()));
  }
}

void test_tiers_and_tips() {
  for (std::uint8_t tier = 0; tier <= 3; ++tier) {
    CHECK(tx::is_valid_tier(tier));
  }
  CHECK(!tx::is_valid_tier(4));
  CHECK(!tx::is_valid_tier(255));

  CHECK_EQ(tx::tip_units(0).value(), std::uint64_t{0});
  CHECK_EQ(tx::tip_units(1).value(), std::uint64_t{1});
  CHECK_EQ(tx::tip_units(2).value(), std::uint64_t{2});
  CHECK_EQ(tx::tip_units(3).value(), std::uint64_t{4});
  CHECK_EQ(tx::tip_units(4).error().code, core::ErrCode::InvalidTier);
  CHECK_EQ(tx::tip_units(255).error().code, core::ErrCode::InvalidTier);
}

void test_transaction_fee() {
  CHECK_EQ(tx::transaction_fee(1'000, 0).value(), std::uint64_t{1'000});
  CHECK_EQ(tx::transaction_fee(1'000, 3).value(), std::uint64_t{1'004});
  CHECK_EQ(tx::transaction_fee(std::numeric_limits<std::uint64_t>::max(), 0).value(),
           std::numeric_limits<std::uint64_t>::max());
  CHECK_EQ(tx::transaction_fee(std::numeric_limits<std::uint64_t>::max(), 1).error().code,
           core::ErrCode::OutOfRange);
  CHECK_EQ(tx::transaction_fee(4, 255).error().code, core::ErrCode::InvalidTier);
}

void test_next_base_fee() {
  const tx::FeePolicy policy{};
  const std::uint64_t previous = 1'000'000;

  CHECK_EQ(tx::next_base_fee(previous, 0, 0, policy).error().code, core::ErrCode::InvalidArgument);

  const auto half = tx::next_base_fee(previous, 500, 1'000, policy);
  CHECK(half.ok());
  CHECK_EQ(half.value(), previous);

  const auto above = tx::next_base_fee(previous, 750, 1'000, policy);
  const auto below = tx::next_base_fee(previous, 250, 1'000, policy);
  CHECK(above.ok() && below.ok());
  if (!(above && below)) {
    return;
  }
  CHECK(above.value() > previous);
  CHECK(below.value() < previous);
  CHECK(above.value() * 10'000 <= previous * 11'250);
  CHECK(below.value() * 10'000 >= previous * 8'750);

  CHECK_EQ(tx::next_base_fee(previous, 1'000, 1'000, policy).value(), std::uint64_t{1'125'000});
  CHECK_EQ(tx::next_base_fee(previous, 0, 1'000, policy).value(), std::uint64_t{875'000});

  // Responses are monotone in block fullness.
  std::uint64_t previous_fee = 0;
  for (std::uint64_t used = 0; used <= 1'000; used += 25) {
    const auto fee = tx::next_base_fee(previous, used, 1'000, policy);
    CHECK(fee.ok());
    if (!fee) {
      return;
    }
    CHECK(fee.value() >= previous_fee);
    previous_fee = fee.value();
  }

  // The floor is a lower bound, including when the previous fee is below it.
  CHECK_EQ(tx::next_base_fee(1'000, 0, 1'000, policy).value(), core::kBaseFeeFloor);
  CHECK_EQ(tx::next_base_fee(900, 500, 1'000, policy).value(), core::kBaseFeeFloor);

  // A capacity smaller than two bytes still has a defined response.
  CHECK_EQ(tx::next_base_fee(previous, 0, 1, policy).value(), previous);
  CHECK(tx::next_base_fee(previous, 1, 1, policy).value() > previous);

  // Growth past the representable range is rejected.
  CHECK_EQ(tx::next_base_fee(std::numeric_limits<std::uint64_t>::max(), 1'000, 1'000, policy)
               .error()
               .code,
           core::ErrCode::OutOfRange);
}

void test_stamp_input() {
  const Hash txid = make_hash(7);
  const tx::PowStamp stamp{.nonce = 42, .difficulty_bits = 20};
  const Hash base = tx::stamp_input(stamp, txid);
  CHECK(hash_equal(base, tx::stamp_input(stamp, txid)));

  tx::PowStamp other = stamp;
  other.nonce = 43;
  CHECK(!hash_equal(base, tx::stamp_input(other, txid)));

  other = stamp;
  other.difficulty_bits = 21;
  CHECK(!hash_equal(base, tx::stamp_input(other, txid)));

  CHECK(!hash_equal(base, tx::stamp_input(stamp, make_hash(8))));

  core::Writer writer;
  writer.u64(stamp.nonce);
  writer.u32(stamp.difficulty_bits);
  const Hash expected = crypto::sha3_512(core::Tag::Stamp, {view(txid), view(writer.data())});
  CHECK(hash_equal(base, expected));
}

}  // namespace

// NOLINTNEXTLINE(bugprone-exception-escape)
int main() {
  test_build_parse_roundtrip();
  test_parse_rejects_bad_size();
  test_parse_rejects_bad_version();
  test_build_validation();
  test_check_cheap_order_and_results();
  test_sighash_deterministic_and_sensitive();
  test_transaction_id();
  test_tiers_and_tips();
  test_transaction_fee();
  test_next_base_fee();
  test_stamp_input();
  return holocron::test::finish();
}
