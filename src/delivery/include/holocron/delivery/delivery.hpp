#pragma once
// Spec: Note delivery (HOLO-ND-*): Kaiburr combiner, Datacron encryption.
//
// A Datacron is exactly 4,096 bytes for this version. The McEliece backend is
// not linked (see IMPLEMENTATION.md), so callers supply the three
// encapsulations; sealing and opening are independent of which backend
// produced them.

#include <array>
#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/keys/keys.hpp"
#include "holocron/note/note.hpp"

namespace holocron::delivery {

inline constexpr std::uint16_t kDatacronVersion = 1;

// Wire layout.
inline constexpr std::size_t kVersionOffset = 0;  // 2
inline constexpr std::size_t kCt1Offset = 2;      // ML-KEM-1024, 1,568
inline constexpr std::size_t kCt2Offset = kCt1Offset + core::kMlKemCiphertextBytes;         // 194
inline constexpr std::size_t kCt3Offset = kCt2Offset + core::kMcelieceCiphertextBytes;      // 56
inline constexpr std::size_t kCiphertextOffset = kCt3Offset + core::kX448KeyBytes;          // 2,212
inline constexpr std::size_t kTagOffset = kCiphertextOffset + core::kDatacronPayloadBytes;  // 64

static_assert(kCt1Offset + core::kMlKemCiphertextBytes == kCt2Offset);
static_assert(kCt2Offset + core::kMcelieceCiphertextBytes == kCt3Offset);
static_assert(kCt3Offset + core::kX448KeyBytes == kCiphertextOffset);
static_assert(kCiphertextOffset + core::kDatacronPayloadBytes == kTagOffset);
static_assert(kTagOffset + core::kHashBytes == core::kDatacronBytes);

// Decrypted payload sections.
inline constexpr std::size_t kPayloadValueOffset = 0;       // 8
inline constexpr std::size_t kPayloadOwnerOffset = 8;       // 64
inline constexpr std::size_t kPayloadRhoOffset = 72;        // 64
inline constexpr std::size_t kPayloadSeedOffset = 136;      // 528
inline constexpr std::size_t kPayloadXOffset = 664;         // 256
inline constexpr std::size_t kPayloadMemoOffset = 920;      // 512
inline constexpr std::size_t kPayloadPaddingOffset = 1432;  // 780

static_assert(kPayloadMemoOffset + core::kMemoBytes == kPayloadPaddingOffset);
static_assert(kPayloadPaddingOffset + 780 == core::kDatacronPayloadBytes);

struct KaiburrCiphertexts {
  core::Bytes ct_mlkem;
  core::Bytes ct_mceliece;
  core::Bytes ct_x448;
};

// The note and its opening, as carried by one Datacron.
struct Payload {
  note::Note note{};
  note::Opening opening{};

  [[nodiscard]] core::Result<core::Bytes> encode() const;
  [[nodiscard]] static core::Result<Payload> decode(core::ByteView bytes);
};

// K = XOF(tag("kaiburr") || ss_1 || ss_2 || ss_3 || ct_1 || ct_2 || ct_3 ||
//         H512(record), 64). HOLO-ND-1.
[[nodiscard]] core::Result<core::FixedBytes<core::kHashBytes>> kaiburr_key(
    const std::array<core::ByteView, 3>& shared_secrets,
    const std::array<core::ByteView, 3>& ciphertexts, core::ByteView record_hash);

// Seals a payload into a 4,096-byte Datacron with key-committing encryption
// (HOLO-ND-2, HOLO-ND-3). K must be 64 bytes.
[[nodiscard]] core::Result<core::FixedBytes<core::kDatacronBytes>> seal(
    const Payload& payload, const KaiburrCiphertexts& ciphertexts, core::ByteView kaiburr_key);

// Checks the version and KMAC tag in constant time before decrypting
// (HOLO-ND-2). Wrong-size, wrong-version or tampered input fails.
[[nodiscard]] core::Result<Payload> open(core::ByteView datacron, core::ByteView kaiburr_key);

// ack_id = KMAC(K, tag("ack-id"), 32), ack = KMAC(K, tag("ack"), 32).
[[nodiscard]] core::Result<core::FixedBytes<32>> ack_id(core::ByteView kaiburr_key);
[[nodiscard]] core::Result<core::FixedBytes<32>> ack(core::ByteView kaiburr_key);

// HOLO-ND-6 recipient checks that need no chain state: the owner tag matches
// and the matrix T has full rank. Chain checks (leaf in tree, rho unused,
// nullifier unspent) follow in the wallet.
[[nodiscard]] core::Status check_payload_static(
    const Payload& payload, const core::FixedBytes<core::kOwnerTagBytes>& address_owner_tag);

}  // namespace holocron::delivery
