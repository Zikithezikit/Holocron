#pragma once
// Spec: Network layer (HOLO-NW-*). Mixnet directory, constant-rate sending and
// transaction submission. The mixnet packet format is a spec open issue, so
// packet construction is an injected transport; scheduling, directory
// verification and entry-node selection are implemented here.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::net {

// Clients send fixed-size packets at a constant rate (HOLO-NW-2, HOLO-NW-8).
struct RateSchedule {
  std::uint64_t slot_micros{0};
  std::size_t packet_bytes{0};
};

struct MixNode {
  core::Bytes identity;
  core::Bytes mlkem_public;   // ML-KEM-1024, 1,568 bytes
  core::Bytes x25519_public;  // 32 bytes
  std::uint8_t layer{0};
  core::Bytes operator_id;
  core::Bytes network_id;
};

// Directory document body. Authorities sign it with SLH-DSA; clients accept a
// document only with at least k of n signatures (HOLO-NW-7).
struct DirectoryDocument {
  std::uint64_t epoch{0};
  std::vector<MixNode> nodes;
};

[[nodiscard]] core::Result<core::Bytes> encode_directory(const DirectoryDocument& document);
[[nodiscard]] core::Result<DirectoryDocument> decode_directory(core::ByteView bytes);
[[nodiscard]] core::FixedBytes<core::kHashBytes> directory_hash(core::ByteView encoded);

// HOLO-NW-7: threshold SLH-DSA signatures over the exact encoded document.
[[nodiscard]] core::Status verify_directory_signatures(
    core::ByteView encoded, std::span<const core::Bytes> signatures,
    std::span<const core::Bytes> authority_public_keys, std::size_t threshold);

// Clients accept a directory only if its hash is on chain.
[[nodiscard]] bool directory_is_on_chain(
    const core::FixedBytes<core::kHashBytes>& hash,
    const std::vector<core::FixedBytes<core::kHashBytes>>& chain_hashes);

// HOLO-NW-7: layer assignment derives from block-hash randomness.
[[nodiscard]] core::Result<std::size_t> choose_entry_node(core::ByteView block_hash,
                                                          std::size_t node_count);

// HOLO-NW-1..5: every wallet message goes through the mixnet; idle slots carry
// cover traffic of the same size.
class PacketTransport {
 public:
  virtual ~PacketTransport() = default;
  PacketTransport(const PacketTransport&) = delete;
  PacketTransport& operator=(const PacketTransport&) = delete;
  PacketTransport(PacketTransport&&) = delete;
  PacketTransport& operator=(PacketTransport&&) = delete;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual core::Status send(core::ByteView packet) = 0;
  // Sends a loop message that must return to the sender.
  [[nodiscard]] virtual core::Status send_loop(core::ByteView packet) = 0;

 protected:
  PacketTransport() = default;
};

// Pads a message to exactly one packet and sends it, or sends cover traffic on
// an idle tick. The packet format itself is an open issue.
class ConstantRateSender {
 public:
  ConstantRateSender(RateSchedule schedule, PacketTransport& transport)
      : schedule_(schedule), transport_(transport) {}

  [[nodiscard]] core::Status tick(core::ByteView real_message);
  [[nodiscard]] core::Status tick_idle();
  [[nodiscard]] const RateSchedule& schedule() const noexcept { return schedule_; }

  // Padding to packet size; an oversized message is split by the caller across
  // several fixed-size classes (HOLO-NW-8).
  [[nodiscard]] core::Result<core::Bytes> fit_one_packet(core::ByteView message) const;

 private:
  RateSchedule schedule_;
  PacketTransport& transport_;
};

// Mailbox polling must run at a constant rate whether or not messages wait.
class ConstantRatePoller {
 public:
  ConstantRatePoller(RateSchedule schedule, PacketTransport& transport)
      : schedule_(schedule), transport_(transport) {}

  [[nodiscard]] core::Status poll();

 private:
  RateSchedule schedule_;
  PacketTransport& transport_;
};

}  // namespace holocron::net
