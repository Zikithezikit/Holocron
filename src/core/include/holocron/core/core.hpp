#pragma once
// Spec: Notation, Appendix B (domain separation tags).
// Core types, byte vocabulary, error handling and protocol constants.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace holocron::core {

using Byte = std::byte;
using Bytes = std::vector<Byte>;
template <std::size_t N>
using FixedBytes = std::array<Byte, N>;
using ByteView = std::span<const Byte>;
using MutByteView = std::span<Byte>;

// Protocol version this code targets (HOLO-AG-1: everything carries a version).
inline constexpr std::string_view kSpecVersion = "0.1.0";
inline constexpr std::string_view kProtocolName = "holocron/v1/";

// Fixed sizes from the spec. Sizes the spec fixes are compile-time constants
// and are asserted where they are assembled (see the modules).
inline constexpr std::size_t kHashBytes = 64;          // SHA3-512 / KMAC256 output
inline constexpr std::size_t kMasterSecretBytes = 64;  // HOLO-KA-1
inline constexpr std::size_t kKeyBytes = 64;           // sk, ak, nk, dk_seed
inline constexpr std::size_t kNoteValueBytes = 8;
inline constexpr std::size_t kOwnerTagBytes = 64;
inline constexpr std::size_t kRhoBytes = 64;
inline constexpr std::size_t kMemoBytes = 512;
inline constexpr std::size_t kNoteMessageBytes = 136;        // v || owner_tag || rho
inline constexpr std::size_t kToeplitzRows = 1088;           // committed message bits
inline constexpr std::size_t kToeplitzCols = 2048;           // L
inline constexpr std::size_t kToeplitzBits = 3135;           // rows + cols - 1
inline constexpr std::size_t kCommitmentSeedBytes = 528;     // T (392) || b (136)
inline constexpr std::size_t kCommitmentOpeningBytes = 256;  // x (2048 bits)
inline constexpr std::size_t kTreeDepth = 48;
inline constexpr std::size_t kAnchorEpochBlocks = 32;
inline constexpr std::size_t kAnchorDepthBlocks = 100;       // A.REORG
inline constexpr std::size_t kCoinbaseMaturityBlocks = 100;  // HOLO-BC-3, M >= 100
inline constexpr std::size_t kAddressBytes = 128;            // 64-byte hash + 64-byte route
inline constexpr std::size_t kProviderIdBytes = 32;
inline constexpr std::size_t kInboxTokenBytes = 32;
inline constexpr std::size_t kDatacronBytes = 4096;  // HOLO-ND-3
inline constexpr std::size_t kDatacronPayloadBytes = 2212;
inline constexpr std::size_t kMlKemPublicKeyBytes = 1568;  // FIPS 203 ML-KEM-1024 ek
inline constexpr std::size_t kMlKemSecretKeyBytes = 3168;  // FIPS 203 ML-KEM-1024 dk
inline constexpr std::size_t kMlKemCiphertextBytes = 1568;
inline constexpr std::size_t kMlKemSeedBytes = 64;
inline constexpr std::size_t kMlKemSharedSecretBytes = 32;
inline constexpr std::size_t kMceliecePublicKeyBytes = 1047319;  // mceliece6960119
inline constexpr std::size_t kMcelieceCiphertextBytes = 194;
inline constexpr std::size_t kMcelieceSeedBytes = 32;
inline constexpr std::size_t kX448KeyBytes = 56;
inline constexpr std::size_t kX448SharedSecretBytes = 56;
inline constexpr std::size_t kAddressRecordBytes = 2 + 8 + kOwnerTagBytes + kMlKemPublicKeyBytes +
                                                   kMceliecePublicKeyBytes + kX448KeyBytes +
                                                   kProviderIdBytes + kInboxTokenBytes;

// Transaction layout (HOLO-TX-1, HOLO-TX-2, HOLO-PF-5). The proof length is a
// fixed per-version constant; the measured value replaces it before mainnet
// (HOLO-TX-7). 128 KiB keeps the byte layout honest until the proof system is
// measured.
inline constexpr std::size_t kTxProofBytes = 128 * 1024;
inline constexpr std::uint16_t kTxVersion = 1;
inline constexpr std::size_t kTxPublicInputBytes =
    2 + (5 * kHashBytes) + 1;  // version || anchor || nf_1 || nf_2 || leaf_1 || leaf_2 || tier
inline constexpr std::size_t kTxBytes = kTxPublicInputBytes + kTxProofBytes;

// Fees, capacity and denial of service. Tip tiers are fixed; the floor is a
// per-version constant, like the base fee units themselves (open issue).
inline constexpr std::array<std::uint64_t, 4> kTipUnits{0, 1, 2, 4};
inline constexpr std::uint64_t kBaseFeeFloor = 1'000;
inline constexpr std::uint64_t kBaseFeeChangeBps = 1'250;  // 12.5% per anchor epoch

}  // namespace holocron::core
