#pragma once
// Spec: Wallet requirements (HOLO-WL-*) and backup (HOLO-ND-7).
//
// This module implements the parts the protocol fixes: intent storage before
// scheduling, uniform release times, payment splitting, and backups that carry
// received note openings. Proving is injected; the STARK backend is external.

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/delivery/delivery.hpp"
#include "holocron/keys/keys.hpp"
#include "holocron/note/note.hpp"
#include "holocron/tx/tx.hpp"

namespace holocron::wallet {

enum class IntentState : unsigned char {
  Reserved = 0,
  Scheduled = 1,
  Released = 2,
  Mined = 3,
  Expired = 4,
  Failed = 5,
};

[[nodiscard]] std::string_view intent_state_name(IntentState state) noexcept;

struct PaymentIntent {
  core::FixedBytes<32> id{};
  keys::Address recipient{};
  std::uint64_t value{0};
  std::uint64_t created_at{0};
  std::uint64_t release_at{0};
  std::uint64_t release_deadline{0};
  IntentState state{IntentState::Reserved};
  std::array<core::FixedBytes<core::kHashBytes>, 2> reserved_notes{};
};

// HOLO-WL-11: the intent and its reserved notes are stored before scheduling.
class IntentStore {
 public:
  [[nodiscard]] core::Status add(const PaymentIntent& intent);
  [[nodiscard]] core::Result<PaymentIntent> get(const core::FixedBytes<32>& id) const;
  [[nodiscard]] core::Status transition(const core::FixedBytes<32>& id, IntentState from,
                                        IntentState to);
  [[nodiscard]] std::vector<PaymentIntent> due(std::uint64_t now) const;
  [[nodiscard]] std::size_t size() const noexcept { return intents_.size(); }

 private:
  std::map<core::FixedBytes<32>, PaymentIntent> intents_;
};

struct WalletConfig {
  std::uint64_t release_window_seconds{21'600};
  std::uint64_t max_release_lateness_seconds{3'600};
  std::uint64_t anchor_epoch_blocks{core::kAnchorEpochBlocks};
};

// Uniform release time in [now, now + window). HOLO-WL-6. Callers supply fresh
// CSPRNG bytes so the choice is independent of user activity.
[[nodiscard]] core::Result<std::uint64_t> schedule_release_time(std::uint64_t now,
                                                                std::uint64_t window_seconds,
                                                                core::ByteView randomness);

// HOLO-WL-8: splits a value into standard denominations. The denomination set
// is a per-version constant supplied by the caller.
[[nodiscard]] core::Result<std::vector<std::uint64_t>> split_payment(
    std::uint64_t value, std::span<const std::uint64_t> denominations);

// A received note, with the opening that only the Datacron and the wallet
// hold. HOLO-ND-7 requires backups to include these.
struct NoteRecord {
  note::Note note{};
  note::Opening opening{};
  core::FixedBytes<core::kHashBytes> leaf{};
  std::uint64_t height{0};
  bool spent{false};
};

// Backup payload. master_secret and dk_seed are zeroizing; in the ratcheted
// design only the current delivery seed is stored.
struct Backup {
  std::uint16_t version{1};
  core::SecretBytes master_secret;
  core::SecretBytes delivery_seed;
  std::uint64_t delivery_epoch{0};
  std::vector<NoteRecord> received_notes;
  std::vector<PaymentIntent> pending_intents;
};

[[nodiscard]] core::Result<core::Bytes> encode_backup(const Backup& backup);
[[nodiscard]] core::Result<Backup> decode_backup(core::ByteView bytes);

// Constant-work mailbox processing (HOLO-WL-3): every Datacron is fully
// decapsulated, combined, tag-checked and parsed whether or not it is valid.
// The caller supplies the keys; the loop must not short-circuit.
class MailboxProcessor {
 public:
  virtual ~MailboxProcessor() = default;
  MailboxProcessor(const MailboxProcessor&) = delete;
  MailboxProcessor& operator=(const MailboxProcessor&) = delete;
  MailboxProcessor(MailboxProcessor&&) = delete;
  MailboxProcessor& operator=(MailboxProcessor&&) = delete;

  // Returns the number of accepted payloads. Invalid entries are counted and
  // discarded only after all fixed work has run.
  [[nodiscard]] virtual core::Result<std::size_t> process_batch(
      std::span<const core::Bytes> datacrons) = 0;

 protected:
  MailboxProcessor() = default;
};

}  // namespace holocron::wallet
