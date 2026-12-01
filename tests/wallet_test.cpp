#include "holocron/wallet/wallet.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <span>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace wallet = holocron::wallet;

using core::Byte;
using core::Bytes;
using core::ByteView;

constexpr std::size_t kSecretBytes = core::kMasterSecretBytes;
constexpr std::size_t kMasterLengthOffset = 2;
constexpr std::size_t kDeliveryLengthOffset = kMasterLengthOffset + 4 + kSecretBytes;
constexpr std::size_t kBackupFixedPrefix = 2 + 4 + kSecretBytes + 4 + kSecretBytes + 8;
constexpr std::size_t kCountBytes = 4;
constexpr std::size_t kEncodedNoteBytes =
    core::kNoteValueBytes + core::kOwnerTagBytes + core::kRhoBytes + core::kMemoBytes +
    core::kCommitmentSeedBytes + core::kCommitmentOpeningBytes + core::kHashBytes + 8 + 1;
constexpr std::size_t kEncodedIntentBytes = 32 + core::kHashBytes + core::kProviderIdBytes +
                                            core::kInboxTokenBytes + (4 * core::kNoteValueBytes) +
                                            1 + (2 * core::kHashBytes);
constexpr std::size_t kNoteSpentOffset =
    core::kNoteValueBytes + core::kOwnerTagBytes + core::kRhoBytes + core::kMemoBytes +
    core::kCommitmentSeedBytes + core::kCommitmentOpeningBytes + core::kHashBytes + 8;
constexpr std::size_t kIntentStateOffset = 32 + core::kHashBytes + core::kProviderIdBytes +
                                           core::kInboxTokenBytes + (4 * core::kNoteValueBytes);

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): size/seed are test fixture helpers.
[[nodiscard]] Bytes pattern(std::size_t size, std::uint8_t seed) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<Byte>((i * 31U + seed) & 0xFFU);
  }
  return out;
}

template <std::size_t N>
[[nodiscard]] core::FixedBytes<N> fixed_pattern(std::uint8_t seed) {
  core::FixedBytes<N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out.at(i) = static_cast<Byte>((i * 31U + seed) & 0xFFU);
  }
  return out;
}

[[nodiscard]] core::SecretBytes secret_pattern(std::uint8_t seed) {
  return core::SecretBytes{pattern(kSecretBytes, seed)};
}

[[nodiscard]] wallet::NoteRecord make_note(std::uint8_t seed) {
  wallet::NoteRecord record;
  record.note.value = static_cast<std::uint64_t>(seed) + 1'000U;
  record.note.owner_tag = fixed_pattern<core::kOwnerTagBytes>(seed);
  record.note.rho = fixed_pattern<core::kRhoBytes>(static_cast<std::uint8_t>(seed + 1U));
  record.note.memo = fixed_pattern<core::kMemoBytes>(static_cast<std::uint8_t>(seed + 2U));
  record.opening.seed =
      fixed_pattern<core::kCommitmentSeedBytes>(static_cast<std::uint8_t>(seed + 3U));
  record.opening.x =
      fixed_pattern<core::kCommitmentOpeningBytes>(static_cast<std::uint8_t>(seed + 4U));
  record.leaf = fixed_pattern<core::kHashBytes>(static_cast<std::uint8_t>(seed + 5U));
  record.height = static_cast<std::uint64_t>(seed) + 10U;
  record.spent = (seed % 2U) != 0U;
  return record;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): seed/release are test fixture helpers.
[[nodiscard]] wallet::PaymentIntent make_intent(std::uint8_t seed, std::uint64_t release_at,
                                                wallet::IntentState state) {
  wallet::PaymentIntent intent;
  intent.id = fixed_pattern<32>(seed);
  intent.recipient.record_hash =
      fixed_pattern<core::kHashBytes>(static_cast<std::uint8_t>(seed + 1U));
  intent.recipient.provider_id =
      fixed_pattern<core::kProviderIdBytes>(static_cast<std::uint8_t>(seed + 2U));
  intent.recipient.inbox_token =
      fixed_pattern<core::kInboxTokenBytes>(static_cast<std::uint8_t>(seed + 3U));
  intent.value = static_cast<std::uint64_t>(seed) * 100U;
  intent.created_at = static_cast<std::uint64_t>(seed) + 1U;
  intent.release_at = release_at;
  intent.release_deadline = release_at + 1'000U;
  intent.state = state;
  intent.reserved_notes[0] = fixed_pattern<core::kHashBytes>(static_cast<std::uint8_t>(seed + 4U));
  intent.reserved_notes[1] = fixed_pattern<core::kHashBytes>(static_cast<std::uint8_t>(seed + 5U));
  return intent;
}

void test_intent_store() {
  // HOLO-WL-11: store the intent and its reserved notes before scheduling.
  wallet::IntentStore store;

  const auto a = make_intent(1, 100, wallet::IntentState::Scheduled);
  const auto b = make_intent(2, 50, wallet::IntentState::Scheduled);
  const auto c = make_intent(3, 50, wallet::IntentState::Reserved);
  const auto d = make_intent(4, 200, wallet::IntentState::Scheduled);

  CHECK(store.add(a).ok());
  CHECK(store.add(b).ok());
  CHECK(store.add(c).ok());
  CHECK(store.add(d).ok());
  CHECK_EQ(store.size(), static_cast<std::size_t>(4));
  CHECK_EQ(store.add(a).code(), core::ErrCode::Duplicate);
  CHECK_EQ(store.size(), static_cast<std::size_t>(4));

  const auto fetched = store.get(a.id);
  CHECK(fetched.ok());
  if (fetched.ok()) {
    CHECK_EQ(fetched.value().id, a.id);
    CHECK_EQ(fetched.value().value, a.value);
    CHECK_EQ(fetched.value().state, a.state);
    CHECK_EQ(fetched.value().reserved_notes[0], a.reserved_notes[0]);
    CHECK_EQ(fetched.value().reserved_notes[1], a.reserved_notes[1]);
  }

  const core::FixedBytes<32> missing_id = fixed_pattern<32>(99);
  const auto missing = store.get(missing_id);
  CHECK(!missing.ok());
  CHECK_EQ(missing.code(), core::ErrCode::NotFound);

  CHECK(store.transition(a.id, wallet::IntentState::Scheduled, wallet::IntentState::Released).ok());
  const auto released = store.get(a.id);
  CHECK(released.ok());
  if (released.ok()) {
    CHECK_EQ(released.value().state, wallet::IntentState::Released);
  }

  const auto wrong_state =
      store.transition(a.id, wallet::IntentState::Scheduled, wallet::IntentState::Mined);
  CHECK(!wrong_state.ok());
  CHECK_EQ(wrong_state.code(), core::ErrCode::InvalidState);

  const auto absent =
      store.transition(missing_id, wallet::IntentState::Reserved, wallet::IntentState::Scheduled);
  CHECK(!absent.ok());
  CHECK_EQ(absent.code(), core::ErrCode::NotFound);

  const auto at_50 = store.due(50);
  CHECK_EQ(at_50.size(), static_cast<std::size_t>(1));
  if (at_50.size() == 1) {
    CHECK_EQ(at_50[0].id, b.id);
  }

  const auto at_49 = store.due(49);
  CHECK(at_49.empty());

  const auto at_200 = store.due(200);
  CHECK_EQ(at_200.size(), static_cast<std::size_t>(2));
  if (at_200.size() == 2) {
    CHECK_EQ(at_200[0].id, b.id);
    CHECK_EQ(at_200[1].id, d.id);
  }

  // Same release time is ordered by id.
  const auto f = make_intent(5, 70, wallet::IntentState::Scheduled);
  const auto e = make_intent(10, 70, wallet::IntentState::Scheduled);
  CHECK(store.add(f).ok());
  CHECK(store.add(e).ok());

  const auto at_70 = store.due(70);
  CHECK_EQ(at_70.size(), static_cast<std::size_t>(3));
  if (at_70.size() == 3) {
    CHECK_EQ(at_70[0].id, b.id);
    CHECK_EQ(at_70[1].id, f.id);
    CHECK_EQ(at_70[2].id, e.id);
  }
}

void test_schedule_release_time() {
  // HOLO-WL-6: uniform release time in [now, now + window).
  const core::FixedBytes<8> zeros{};
  const auto first = wallet::schedule_release_time(1'000, 100, core::view_of(zeros));
  const auto second = wallet::schedule_release_time(1'000, 100, core::view_of(zeros));
  CHECK(first.ok());
  CHECK(second.ok());
  if (first.ok() && second.ok()) {
    CHECK_EQ(first.value(), second.value());
    CHECK(first.value() >= 1'000U);
    CHECK(first.value() < 1'100U);
  }

  const auto other = wallet::schedule_release_time(1'000, 100, core::view_of(fixed_pattern<8>(1)));
  CHECK(other.ok());
  if (first.ok() && other.ok()) {
    CHECK(first.value() != other.value());
  }

  std::set<std::uint64_t> spread;
  for (std::uint8_t seed = 0; seed < 16; ++seed) {
    const auto scheduled =
        wallet::schedule_release_time(5'000, 100, core::view_of(fixed_pattern<8>(seed)));
    CHECK(scheduled.ok());
    if (scheduled.ok()) {
      CHECK(scheduled.value() >= 5'000U);
      CHECK(scheduled.value() < 5'100U);
      spread.insert(scheduled.value());
    }
  }
  CHECK(spread.size() > static_cast<std::size_t>(1));

  const auto short_randomness =
      wallet::schedule_release_time(0, 100, core::view_of(fixed_pattern<7>(0)));
  CHECK(!short_randomness.ok());
  CHECK_EQ(short_randomness.code(), core::ErrCode::InvalidArgument);

  const auto zero_window = wallet::schedule_release_time(0, 0, core::view_of(zeros));
  CHECK(!zero_window.ok());
  CHECK_EQ(zero_window.code(), core::ErrCode::InvalidArgument);

  core::FixedBytes<8> offset_ninety_nine{};
  offset_ninety_nine[0] = Byte{99};
  const std::uint64_t max = std::numeric_limits<std::uint64_t>::max();

  const auto overflow =
      wallet::schedule_release_time(max - 5U, 100, core::view_of(offset_ninety_nine));
  CHECK(!overflow.ok());
  CHECK_EQ(overflow.code(), core::ErrCode::OutOfRange);

  const auto boundary =
      wallet::schedule_release_time(max - 99U, 100, core::view_of(offset_ninety_nine));
  CHECK(boundary.ok());
  if (boundary.ok()) {
    CHECK_EQ(boundary.value(), max);
  }
}

void test_split_payment() {
  // HOLO-WL-8: standard denominations, largest first.
  const std::vector<std::uint64_t> denominations{1, 5, 10, 50};
  const std::vector<std::uint64_t> expected{50, 10, 5, 1, 1, 1};

  const auto parts = wallet::split_payment(68, denominations);
  CHECK(parts.ok());
  if (parts.ok()) {
    CHECK_EQ(parts.value(), expected);
  }

  const std::vector<std::uint64_t> unsorted{50, 1, 10, 5};
  const auto sorted_parts = wallet::split_payment(68, unsorted);
  CHECK(sorted_parts.ok());
  if (sorted_parts.ok()) {
    CHECK_EQ(sorted_parts.value(), expected);
  }

  const auto zero = wallet::split_payment(0, denominations);
  CHECK(zero.ok());
  if (zero.ok()) {
    CHECK(zero.value().empty());
  }

  const std::vector<std::uint64_t> five_ten{5, 10};
  const auto unrepresentable = wallet::split_payment(7, five_ten);
  CHECK(!unrepresentable.ok());
  CHECK_EQ(unrepresentable.code(), core::ErrCode::OutOfRange);

  const std::vector<std::uint64_t> threes{3};
  const auto remainder = wallet::split_payment(10, threes);
  CHECK(!remainder.ok());
  CHECK_EQ(remainder.code(), core::ErrCode::OutOfRange);

  const std::vector<std::uint64_t> empty;
  const auto no_denominations = wallet::split_payment(10, empty);
  CHECK(!no_denominations.ok());
  CHECK_EQ(no_denominations.code(), core::ErrCode::InvalidArgument);

  const std::vector<std::uint64_t> with_zero{1, 0, 5};
  const auto bad_denominations = wallet::split_payment(10, with_zero);
  CHECK(!bad_denominations.ok());
  CHECK_EQ(bad_denominations.code(), core::ErrCode::InvalidArgument);
}

void test_backup_round_trip() {
  // HOLO-ND-7: backups include the received note openings.
  wallet::Backup backup;
  backup.version = 1;
  backup.master_secret = secret_pattern(10);
  backup.delivery_seed = secret_pattern(20);
  backup.delivery_epoch = 42;
  backup.received_notes.push_back(make_note(1));
  backup.received_notes.push_back(make_note(2));
  backup.pending_intents.push_back(make_intent(7, 500, wallet::IntentState::Scheduled));

  const auto encoded = wallet::encode_backup(backup);
  CHECK(encoded.ok());
  if (!encoded.ok()) {
    return;
  }
  const std::size_t expected_size = kBackupFixedPrefix + kCountBytes + (2 * kEncodedNoteBytes) +
                                    kCountBytes + kEncodedIntentBytes;
  CHECK_EQ(encoded.value().size(), expected_size);

  const auto decoded =
      wallet::decode_backup(ByteView{encoded.value().data(), encoded.value().size()});
  CHECK(decoded.ok());
  if (!decoded.ok()) {
    return;
  }
  const wallet::Backup& out = decoded.value();

  CHECK_EQ(out.version, static_cast<std::uint16_t>(1));
  CHECK(core::bytes_equal(out.master_secret.view(), backup.master_secret.view()));
  CHECK(core::bytes_equal(out.delivery_seed.view(), backup.delivery_seed.view()));
  CHECK_EQ(out.delivery_epoch, static_cast<std::uint64_t>(42));
  CHECK_EQ(out.received_notes.size(), static_cast<std::size_t>(2));

  for (std::size_t i = 0; i < backup.received_notes.size() && i < out.received_notes.size(); ++i) {
    const wallet::NoteRecord& expected = backup.received_notes[i];
    const wallet::NoteRecord& actual = out.received_notes[i];
    CHECK_EQ(actual.note.value, expected.note.value);
    CHECK_EQ(actual.note.owner_tag, expected.note.owner_tag);
    CHECK_EQ(actual.note.rho, expected.note.rho);
    CHECK_EQ(actual.note.memo, expected.note.memo);
    CHECK_EQ(actual.opening.seed, expected.opening.seed);
    CHECK_EQ(actual.opening.x, expected.opening.x);
    CHECK_EQ(actual.leaf, expected.leaf);
    CHECK_EQ(actual.height, expected.height);
    CHECK_EQ(actual.spent, expected.spent);
  }

  CHECK_EQ(out.pending_intents.size(), static_cast<std::size_t>(1));
  if (!backup.pending_intents.empty() && !out.pending_intents.empty()) {
    const wallet::PaymentIntent& expected = backup.pending_intents[0];
    const wallet::PaymentIntent& actual = out.pending_intents[0];
    CHECK_EQ(actual.id, expected.id);
    CHECK_EQ(actual.recipient.record_hash, expected.recipient.record_hash);
    CHECK_EQ(actual.recipient.provider_id, expected.recipient.provider_id);
    CHECK_EQ(actual.recipient.inbox_token, expected.recipient.inbox_token);
    CHECK_EQ(actual.value, expected.value);
    CHECK_EQ(actual.created_at, expected.created_at);
    CHECK_EQ(actual.release_at, expected.release_at);
    CHECK_EQ(actual.release_deadline, expected.release_deadline);
    CHECK_EQ(actual.state, expected.state);
    CHECK_EQ(actual.reserved_notes[0], expected.reserved_notes[0]);
    CHECK_EQ(actual.reserved_notes[1], expected.reserved_notes[1]);
  }
}

void test_backup_rejects_malformed() {
  wallet::Backup backup;
  backup.master_secret = secret_pattern(30);
  backup.delivery_seed = secret_pattern(31);
  backup.delivery_epoch = 1;
  backup.pending_intents.push_back(make_intent(8, 10, wallet::IntentState::Scheduled));

  const auto encoded = wallet::encode_backup(backup);
  CHECK(encoded.ok());
  if (!encoded.ok()) {
    return;
  }
  const Bytes& valid = encoded.value();

  const auto truncated = wallet::decode_backup(ByteView{valid.data(), valid.size() - 1});
  CHECK(!truncated.ok());

  Bytes trailing = valid;
  trailing.push_back(Byte{0});
  const auto with_trailing = wallet::decode_backup(ByteView{trailing.data(), trailing.size()});
  CHECK(!with_trailing.ok());

  Bytes wrong_master = valid;
  wrong_master[kMasterLengthOffset] = Byte{63};
  const auto bad_master = wallet::decode_backup(ByteView{wrong_master.data(), wrong_master.size()});
  CHECK(!bad_master.ok());
  CHECK_EQ(bad_master.code(), core::ErrCode::InvalidSize);

  Bytes wrong_delivery = valid;
  wrong_delivery[kDeliveryLengthOffset] = Byte{63};
  const auto bad_delivery =
      wallet::decode_backup(ByteView{wrong_delivery.data(), wrong_delivery.size()});
  CHECK(!bad_delivery.ok());
  CHECK_EQ(bad_delivery.code(), core::ErrCode::InvalidSize);

  Bytes bad_state = valid;
  const std::size_t state_offset =
      kBackupFixedPrefix + kCountBytes + kCountBytes + kIntentStateOffset;
  CHECK(state_offset < bad_state.size());
  bad_state[state_offset] = Byte{6};
  const auto bad_intent = wallet::decode_backup(ByteView{bad_state.data(), bad_state.size()});
  CHECK(!bad_intent.ok());
  CHECK_EQ(bad_intent.code(), core::ErrCode::InvalidEncoding);

  wallet::Backup with_note;
  with_note.master_secret = secret_pattern(40);
  with_note.delivery_seed = secret_pattern(41);
  with_note.delivery_epoch = 3;
  with_note.received_notes.push_back(make_note(3));
  const auto encoded_note = wallet::encode_backup(with_note);
  CHECK(encoded_note.ok());
  if (!encoded_note.ok()) {
    return;
  }

  Bytes bad_spent = encoded_note.value();
  const std::size_t spent_offset = kBackupFixedPrefix + kCountBytes + kNoteSpentOffset;
  CHECK(spent_offset < bad_spent.size());
  bad_spent[spent_offset] = Byte{2};
  const auto bad_note = wallet::decode_backup(ByteView{bad_spent.data(), bad_spent.size()});
  CHECK(!bad_note.ok());
  CHECK_EQ(bad_note.code(), core::ErrCode::InvalidEncoding);
}

}  // namespace

int main() {
  test_intent_store();
  test_schedule_release_time();
  test_split_payment();
  test_backup_round_trip();
  test_backup_rejects_malformed();
  return holocron::test::finish();
}
