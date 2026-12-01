#pragma once
// Spec: Notes, commitments and nullifiers (HOLO-NC-*).
//
// A note commits to (v, owner_tag, rho) with the Halevi-Micali construction:
// a random affine Toeplitz matrix T, a uniform x, b = m xor T*x, and a hash of
// x. The memo is not committed; it travels in the Datacron.

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/keys/keys.hpp"

namespace holocron::note {

// Committed message: v || owner_tag || rho (136 bytes).
inline constexpr std::size_t kValueOffset = 0;
inline constexpr std::size_t kOwnerTagOffset = kValueOffset + core::kNoteValueBytes;
inline constexpr std::size_t kRhoOffset = kOwnerTagOffset + core::kOwnerTagBytes;
static_assert(kRhoOffset + core::kRhoBytes == core::kNoteMessageBytes);

// s = T (392 bytes, 3,135 bits used) || b (136 bytes). See HOLO-NC-1.
inline constexpr std::size_t kToeplitzBytes = 392;
inline constexpr std::size_t kToeplitzBOffset = kToeplitzBytes;
static_assert(kToeplitzBytes + core::kNoteMessageBytes == core::kCommitmentSeedBytes);
static_assert(kToeplitzBytes * 8 >= core::kToeplitzBits);

struct Note {
  std::uint64_t value{0};
  core::FixedBytes<core::kOwnerTagBytes> owner_tag{};
  core::FixedBytes<core::kRhoBytes> rho{};
  core::FixedBytes<core::kMemoBytes> memo{};
};

// The opening is (s, x). x is 2,048 bits; s carries T and b.
struct Opening {
  core::FixedBytes<core::kCommitmentSeedBytes> seed{};
  core::FixedBytes<core::kCommitmentOpeningBytes> x{};
};

struct Commitment {
  core::FixedBytes<core::kCommitmentSeedBytes> seed{};
  core::FixedBytes<core::kHashBytes> c{};
  core::FixedBytes<core::kHashBytes> leaf{};
};

// Applies the Toeplitz matrix packed in seed[0..392) to x and returns the
// 1,088-bit product (136 bytes). Exposed so tests can pin the packing.
// HOLO-NC-1.
[[nodiscard]] core::FixedBytes<core::kNoteMessageBytes> toeplitz_multiply(core::ByteView toeplitz,
                                                                          core::ByteView x);

// True when T has rank 1,088 over GF(2) (HOLO-ND-6(e)).
[[nodiscard]] bool toeplitz_full_rank(core::ByteView toeplitz);

// Samples x and T uniformly from the CSPRNG (HOLO-NC-2). b is left zero until
// open_note fills it.
[[nodiscard]] core::Result<Opening> fresh_opening();

// Given a note and an opening, computes b = m xor T*x, writes the full seed
// into the commitment, and derives c and the tree leaf. HOLO-NC-1.
[[nodiscard]] core::Result<Commitment> open_note(const Note& note, const Opening& opening);

// Fresh commitment: samples an opening uniformly, then opens the note.
[[nodiscard]] core::Result<std::pair<Commitment, Opening>> commit_note(const Note& note);

// Checks T*x xor b = m and that c and the leaf were built from x and s.
[[nodiscard]] core::Status verify_opening(const Note& note, const Opening& opening,
                                          const Commitment& commitment);

// leaf = H512(tag("leaf") || s || c) and c = H512(tag("cm") || x).
[[nodiscard]] core::FixedBytes<core::kHashBytes> commitment_hash(const Opening& opening);
[[nodiscard]] core::FixedBytes<core::kHashBytes> commitment_leaf(
    const core::FixedBytes<core::kCommitmentSeedBytes>& seed,
    const core::FixedBytes<core::kHashBytes>& c);

// rho_j = H512(tag("rho") || nf_1 || nf_2 || j || r_j), j one byte. HOLO-NC-3.
[[nodiscard]] core::Result<core::FixedBytes<core::kRhoBytes>> derive_output_rho(
    const core::FixedBytes<core::kHashBytes>& nf1, const core::FixedBytes<core::kHashBytes>& nf2,
    std::uint8_t index, core::ByteView randomness);

// rho_j = H512(tag("rho-cb") || height || j || r_j), height 8 bytes LE.
[[nodiscard]] core::Result<core::FixedBytes<core::kRhoBytes>> derive_coinbase_rho(
    std::uint64_t height, std::uint8_t index, core::ByteView randomness);

// nf = KMAC(nk, tag("nf") || rho, 64). HOLO-NC-4.
// constant-time
[[nodiscard]] core::Result<core::FixedBytes<core::kHashBytes>> nullifier(
    core::ByteView nk, const core::FixedBytes<core::kRhoBytes>& rho);

// A dummy input has value zero and a fresh random rho (HOLO-NC-3).
[[nodiscard]] core::Result<core::FixedBytes<core::kRhoBytes>> fresh_dummy_rho();

}  // namespace holocron::note
