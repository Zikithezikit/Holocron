#include "holocron/wallet/wallet.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::wallet {
namespace {

using core::Byte;
using core::Bytes;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::Result;
using core::Status;

// Fixed sizes of the backup wire format.
constexpr std::size_t kSecretBytes = core::kMasterSecretBytes;  // 64
constexpr std::size_t kEncodedNoteBytes =
    core::kNoteValueBytes + core::kOwnerTagBytes + core::kRhoBytes + core::kMemoBytes +
    core::kCommitmentSeedBytes + core::kCommitmentOpeningBytes + core::kHashBytes + 8 + 1;
constexpr std::size_t kEncodedIntentBytes = 32 + core::kHashBytes + core::kProviderIdBytes +
                                            core::kInboxTokenBytes + (4 * core::kNoteValueBytes) +
                                            1 + (2 * core::kHashBytes);

[[nodiscard]] Result<std::uint32_t> backup_count(std::size_t count) {
  if (count > std::numeric_limits<std::uint32_t>::max()) {
    return Result<std::uint32_t>::err(ErrCode::OutOfRange, "backup count too large");
  }
  return Result<std::uint32_t>::ok(static_cast<std::uint32_t>(count));
}

[[nodiscard]] bool valid_intent_state(IntentState state) noexcept {
  return static_cast<std::uint8_t>(state) <= 5;
}

template <std::size_t N>
[[nodiscard]] Result<FixedBytes<N>> read_fixed(core::Reader& reader, std::string_view what) {
  auto bytes = reader.take(N);
  if (!bytes) {
    return Result<FixedBytes<N>>::err(bytes.code(), what);
  }
  return Result<FixedBytes<N>>::ok(core::fixed_from_unchecked<N>(bytes.value()));
}

void write_note(core::Writer& writer, const NoteRecord& record) {
  writer.u64(record.note.value);
  writer.bytes(core::view_of(record.note.owner_tag));
  writer.bytes(core::view_of(record.note.rho));
  writer.bytes(core::view_of(record.note.memo));
  writer.bytes(core::view_of(record.opening.seed));
  writer.bytes(core::view_of(record.opening.x));
  writer.bytes(core::view_of(record.leaf));
  writer.u64(record.height);
  writer.u8(record.spent ? 1 : 0);
}

[[nodiscard]] Result<NoteRecord> read_note(core::Reader& reader) {
  NoteRecord record;

  auto value = reader.u64();
  if (!value) {
    return Result<NoteRecord>::err(value.code(), "note value");
  }
  record.note.value = value.value();

  auto owner_tag = read_fixed<core::kOwnerTagBytes>(reader, "note owner tag");
  if (!owner_tag) {
    return Result<NoteRecord>::err(owner_tag.code(), "note owner tag");
  }
  record.note.owner_tag = owner_tag.value();

  auto rho = read_fixed<core::kRhoBytes>(reader, "note rho");
  if (!rho) {
    return Result<NoteRecord>::err(rho.code(), "note rho");
  }
  record.note.rho = rho.value();

  auto memo = read_fixed<core::kMemoBytes>(reader, "note memo");
  if (!memo) {
    return Result<NoteRecord>::err(memo.code(), "note memo");
  }
  record.note.memo = memo.value();

  auto seed = read_fixed<core::kCommitmentSeedBytes>(reader, "opening seed");
  if (!seed) {
    return Result<NoteRecord>::err(seed.code(), "opening seed");
  }
  record.opening.seed = seed.value();

  auto x = read_fixed<core::kCommitmentOpeningBytes>(reader, "opening x");
  if (!x) {
    return Result<NoteRecord>::err(x.code(), "opening x");
  }
  record.opening.x = x.value();

  auto leaf = read_fixed<core::kHashBytes>(reader, "note leaf");
  if (!leaf) {
    return Result<NoteRecord>::err(leaf.code(), "note leaf");
  }
  record.leaf = leaf.value();

  auto height = reader.u64();
  if (!height) {
    return Result<NoteRecord>::err(height.code(), "note height");
  }
  record.height = height.value();

  auto spent = reader.u8();
  if (!spent) {
    return Result<NoteRecord>::err(spent.code(), "note spent flag");
  }
  if (spent.value() > 1) {
    return Result<NoteRecord>::err(ErrCode::InvalidEncoding, "bad note spent flag");
  }
  record.spent = spent.value() == 1;

  return Result<NoteRecord>::ok(record);
}

void write_intent(core::Writer& writer, const PaymentIntent& intent) {
  writer.bytes(core::view_of(intent.id));
  writer.bytes(core::view_of(intent.recipient.record_hash));
  writer.bytes(core::view_of(intent.recipient.provider_id));
  writer.bytes(core::view_of(intent.recipient.inbox_token));
  writer.u64(intent.value);
  writer.u64(intent.created_at);
  writer.u64(intent.release_at);
  writer.u64(intent.release_deadline);
  writer.u8(static_cast<std::uint8_t>(intent.state));
  writer.bytes(core::view_of(intent.reserved_notes[0]));
  writer.bytes(core::view_of(intent.reserved_notes[1]));
}

[[nodiscard]] Result<PaymentIntent> read_intent(core::Reader& reader) {
  PaymentIntent intent;

  auto id = read_fixed<32>(reader, "intent id");
  if (!id) {
    return Result<PaymentIntent>::err(id.code(), "intent id");
  }
  intent.id = id.value();

  auto record_hash = read_fixed<core::kHashBytes>(reader, "recipient record hash");
  if (!record_hash) {
    return Result<PaymentIntent>::err(record_hash.code(), "recipient record hash");
  }
  intent.recipient.record_hash = record_hash.value();

  auto provider_id = read_fixed<core::kProviderIdBytes>(reader, "recipient provider id");
  if (!provider_id) {
    return Result<PaymentIntent>::err(provider_id.code(), "recipient provider id");
  }
  intent.recipient.provider_id = provider_id.value();

  auto inbox_token = read_fixed<core::kInboxTokenBytes>(reader, "recipient inbox token");
  if (!inbox_token) {
    return Result<PaymentIntent>::err(inbox_token.code(), "recipient inbox token");
  }
  intent.recipient.inbox_token = inbox_token.value();

  auto value = reader.u64();
  if (!value) {
    return Result<PaymentIntent>::err(value.code(), "intent value");
  }
  intent.value = value.value();

  auto created_at = reader.u64();
  if (!created_at) {
    return Result<PaymentIntent>::err(created_at.code(), "intent created_at");
  }
  intent.created_at = created_at.value();

  auto release_at = reader.u64();
  if (!release_at) {
    return Result<PaymentIntent>::err(release_at.code(), "intent release_at");
  }
  intent.release_at = release_at.value();

  auto release_deadline = reader.u64();
  if (!release_deadline) {
    return Result<PaymentIntent>::err(release_deadline.code(), "intent release_deadline");
  }
  intent.release_deadline = release_deadline.value();

  auto state = reader.u8();
  if (!state) {
    return Result<PaymentIntent>::err(state.code(), "intent state");
  }
  if (state.value() > 5) {
    return Result<PaymentIntent>::err(ErrCode::InvalidEncoding, "bad intent state");
  }
  intent.state = static_cast<IntentState>(state.value());

  auto first = read_fixed<core::kHashBytes>(reader, "reserved note");
  if (!first) {
    return Result<PaymentIntent>::err(first.code(), "reserved note");
  }
  intent.reserved_notes[0] = first.value();

  auto second = read_fixed<core::kHashBytes>(reader, "reserved note");
  if (!second) {
    return Result<PaymentIntent>::err(second.code(), "reserved note");
  }
  intent.reserved_notes[1] = second.value();

  return Result<PaymentIntent>::ok(intent);
}

}  // namespace

std::string_view intent_state_name(IntentState state) noexcept {
  // Stable names for logs, backups and the UI.
  switch (state) {
    case IntentState::Reserved:
      return "Reserved";
    case IntentState::Scheduled:
      return "Scheduled";
    case IntentState::Released:
      return "Released";
    case IntentState::Mined:
      return "Mined";
    case IntentState::Expired:
      return "Expired";
    case IntentState::Failed:
      return "Failed";
  }
  return "Unknown";
}

Status IntentStore::add(const PaymentIntent& intent) {
  // HOLO-WL-11: the intent and its reserved notes are stored before scheduling.
  const auto [position, inserted] = intents_.emplace(intent.id, intent);
  if (!inserted) {
    return core::fail(ErrCode::Duplicate, "intent already stored");
  }
  return Status::success();
}

Result<PaymentIntent> IntentStore::get(const FixedBytes<32>& id) const {
  const auto found = intents_.find(id);
  if (found == intents_.end()) {
    return Result<PaymentIntent>::err(ErrCode::NotFound, "intent not found");
  }
  return Result<PaymentIntent>::ok(found->second);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): from/to are the spec API.
Status IntentStore::transition(const FixedBytes<32>& id, IntentState from, IntentState to) {
  const auto found = intents_.find(id);
  if (found == intents_.end()) {
    return core::fail(ErrCode::NotFound, "intent not found");
  }
  if (found->second.state != from) {
    return core::fail(ErrCode::InvalidState, "intent is not in the expected state");
  }
  found->second.state = to;
  return Status::success();
}

std::vector<PaymentIntent> IntentStore::due(std::uint64_t now) const {
  // HOLO-WL-6: release only scheduled intents whose release time has arrived.
  std::vector<PaymentIntent> result;
  for (const auto& [id, intent] : intents_) {
    (void)id;
    if (intent.state == IntentState::Scheduled && intent.release_at <= now) {
      result.push_back(intent);
    }
  }
  std::sort(result.begin(), result.end(), [](const PaymentIntent& a, const PaymentIntent& b) {
    if (a.release_at != b.release_at) {
      return a.release_at < b.release_at;
    }
    return a.id < b.id;
  });
  return result;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): now/window are the spec API.
Result<std::uint64_t> schedule_release_time(std::uint64_t now, std::uint64_t window_seconds,
                                            ByteView randomness) {
  // HOLO-WL-6: callers supply fresh CSPRNG bytes; the offset is uniform over
  // the window and independent of user activity.
  if (randomness.size() < 8) {
    return Result<std::uint64_t>::err(ErrCode::InvalidArgument,
                                      "release randomness must be at least 8 bytes");
  }
  if (window_seconds == 0) {
    return Result<std::uint64_t>::err(ErrCode::InvalidArgument, "release window must be positive");
  }
  core::Reader reader{randomness};
  auto value = reader.u64();
  if (!value) {
    return Result<std::uint64_t>::err(value.code(), "release randomness");
  }
  const std::uint64_t offset = value.value() % window_seconds;
  if (offset > std::numeric_limits<std::uint64_t>::max() - now) {
    return Result<std::uint64_t>::err(ErrCode::OutOfRange, "release time overflow");
  }
  return Result<std::uint64_t>::ok(now + offset);
}

Result<std::vector<std::uint64_t>> split_payment(std::uint64_t value,
                                                 std::span<const std::uint64_t> denominations) {
  // HOLO-WL-8: keep notes in standard denominations and split large payments.
  if (denominations.empty()) {
    return Result<std::vector<std::uint64_t>>::err(ErrCode::InvalidArgument,
                                                   "denominations must not be empty");
  }
  for (const std::uint64_t denomination : denominations) {
    if (denomination == 0) {
      return Result<std::vector<std::uint64_t>>::err(ErrCode::InvalidArgument,
                                                     "denomination must be nonzero");
    }
  }
  if (value == 0) {
    return Result<std::vector<std::uint64_t>>::ok(std::vector<std::uint64_t>{});
  }

  std::vector<std::uint64_t> sorted(denominations.begin(), denominations.end());
  std::sort(sorted.begin(), sorted.end(), [](std::uint64_t a, std::uint64_t b) { return a > b; });

  std::vector<std::uint64_t> parts;
  std::uint64_t remaining = value;
  for (const std::uint64_t denomination : sorted) {
    const std::uint64_t count = remaining / denomination;
    for (std::uint64_t i = 0; i < count; ++i) {
      parts.push_back(denomination);
    }
    remaining -= count * denomination;
  }
  if (remaining != 0) {
    return Result<std::vector<std::uint64_t>>::err(ErrCode::OutOfRange,
                                                   "value cannot be represented exactly");
  }
  return Result<std::vector<std::uint64_t>>::ok(std::move(parts));
}

Result<Bytes> encode_backup(const Backup& backup) {
  // HOLO-ND-7: backups carry received note openings, which master_secret cannot
  // recover.
  if (backup.master_secret.size() != kSecretBytes) {
    return Result<Bytes>::err(ErrCode::InvalidSize, "master secret must be 64 bytes");
  }
  if (backup.delivery_seed.size() != kSecretBytes) {
    return Result<Bytes>::err(ErrCode::InvalidSize, "delivery seed must be 64 bytes");
  }
  const auto note_count = backup_count(backup.received_notes.size());
  if (!note_count) {
    return Result<Bytes>::err(note_count.code(), "note count");
  }
  const auto intent_count = backup_count(backup.pending_intents.size());
  if (!intent_count) {
    return Result<Bytes>::err(intent_count.code(), "intent count");
  }
  for (const PaymentIntent& intent : backup.pending_intents) {
    if (!valid_intent_state(intent.state)) {
      return Result<Bytes>::err(ErrCode::InvalidArgument, "bad intent state");
    }
  }

  core::Writer writer;
  writer.u16(backup.version);
  writer.u32(static_cast<std::uint32_t>(backup.master_secret.size()));
  writer.bytes(backup.master_secret.view());
  writer.u32(static_cast<std::uint32_t>(backup.delivery_seed.size()));
  writer.bytes(backup.delivery_seed.view());
  writer.u64(backup.delivery_epoch);
  writer.u32(note_count.value());
  for (const NoteRecord& record : backup.received_notes) {
    write_note(writer, record);
  }
  writer.u32(intent_count.value());
  for (const PaymentIntent& intent : backup.pending_intents) {
    write_intent(writer, intent);
  }
  return Result<Bytes>::ok(writer.take());
}

Result<Backup> decode_backup(ByteView bytes) {
  // HOLO-ND-7: restore the secrets and the received note openings together.
  core::Reader reader{bytes};

  auto version = reader.u16();
  if (!version) {
    return Result<Backup>::err(version.code(), "backup version");
  }

  auto master_length = reader.u32();
  if (!master_length) {
    return Result<Backup>::err(master_length.code(), "master secret length");
  }
  if (master_length.value() != kSecretBytes) {
    return Result<Backup>::err(ErrCode::InvalidSize, "master secret must be 64 bytes");
  }
  auto master = reader.take(master_length.value());
  if (!master) {
    return Result<Backup>::err(master.code(), "master secret");
  }

  auto delivery_length = reader.u32();
  if (!delivery_length) {
    return Result<Backup>::err(delivery_length.code(), "delivery seed length");
  }
  if (delivery_length.value() != kSecretBytes) {
    return Result<Backup>::err(ErrCode::InvalidSize, "delivery seed must be 64 bytes");
  }
  auto delivery = reader.take(delivery_length.value());
  if (!delivery) {
    return Result<Backup>::err(delivery.code(), "delivery seed");
  }

  auto delivery_epoch = reader.u64();
  if (!delivery_epoch) {
    return Result<Backup>::err(delivery_epoch.code(), "delivery epoch");
  }

  auto note_count_value = reader.u32();
  if (!note_count_value) {
    return Result<Backup>::err(note_count_value.code(), "note count");
  }
  const auto note_count = static_cast<std::size_t>(note_count_value.value());
  if (note_count > reader.remaining() / kEncodedNoteBytes) {
    return Result<Backup>::err(ErrCode::InvalidSize, "note count exceeds input");
  }

  Backup backup;
  backup.version = version.value();
  backup.master_secret = core::SecretBytes{core::copy_bytes(master.value())};
  backup.delivery_seed = core::SecretBytes{core::copy_bytes(delivery.value())};
  backup.delivery_epoch = delivery_epoch.value();
  backup.received_notes.reserve(note_count);
  for (std::size_t i = 0; i < note_count; ++i) {
    auto record = read_note(reader);
    if (!record) {
      return Result<Backup>::err(record.code(), "received note");
    }
    backup.received_notes.push_back(record.value());
  }

  auto intent_count_value = reader.u32();
  if (!intent_count_value) {
    return Result<Backup>::err(intent_count_value.code(), "intent count");
  }
  const auto intent_count = static_cast<std::size_t>(intent_count_value.value());
  if (intent_count > reader.remaining() / kEncodedIntentBytes) {
    return Result<Backup>::err(ErrCode::InvalidSize, "intent count exceeds input");
  }
  backup.pending_intents.reserve(intent_count);
  for (std::size_t i = 0; i < intent_count; ++i) {
    auto intent = read_intent(reader);
    if (!intent) {
      return Result<Backup>::err(intent.code(), "pending intent");
    }
    backup.pending_intents.push_back(intent.value());
  }

  if (!reader.done()) {
    return Result<Backup>::err(ErrCode::InvalidSize, "trailing backup bytes");
  }
  return Result<Backup>::ok(std::move(backup));
}

}  // namespace holocron::wallet
