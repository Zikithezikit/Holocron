#include "holocron/note/note.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::note {
namespace {

using core::Byte;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::MutByteView;
using core::Result;
using core::Status;

// Bits are packed little-endian within each byte: bit k lives in byte k/8 at
// position k % 8.
[[nodiscard]] bool bit_at(ByteView bytes, std::size_t bit) noexcept {
  const std::size_t byte_index = bit / 8;
  const auto shift = static_cast<unsigned int>(bit % 8);
  return ((std::to_integer<unsigned int>(bytes[byte_index]) >> shift) & 1U) != 0U;
}

void set_bit(MutByteView bytes, std::size_t bit, unsigned int value) noexcept {
  const std::size_t byte_index = bit / 8;
  const auto shift = static_cast<unsigned int>(bit % 8);
  bytes[byte_index] |= static_cast<Byte>((value & 1U) << shift);
}

[[nodiscard]] ByteView toeplitz_bits(const FixedBytes<core::kCommitmentSeedBytes>& seed) noexcept {
  return core::view_of(seed).first(kToeplitzBytes);
}

// The committed message m = v || owner_tag || rho, 136 bytes, value as 8
// little-endian bytes.
[[nodiscard]] FixedBytes<core::kNoteMessageBytes> committed_message(const Note& note) noexcept {
  FixedBytes<core::kNoteMessageBytes> message{};
  for (std::size_t i = 0; i < core::kNoteValueBytes; ++i) {
    message[i] = static_cast<Byte>((note.value >> (8U * static_cast<unsigned int>(i))) & 0xFFU);
  }
  for (std::size_t i = 0; i < core::kOwnerTagBytes; ++i) {
    message[kOwnerTagOffset + i] = note.owner_tag[i];
  }
  for (std::size_t i = 0; i < core::kRhoBytes; ++i) {
    message[kRhoOffset + i] = note.rho[i];
  }
  return message;
}

[[nodiscard]] FixedBytes<core::kHashBytes> hash_parts(core::Tag tag,
                                                      std::initializer_list<ByteView> parts) {
  return crypto::sha3_512(tag, parts);
}

// 2,048 columns packed into 32 64-bit words per row.
using RankRow = std::array<std::uint64_t, core::kToeplitzCols / 64>;
constexpr std::size_t kRankWords = core::kToeplitzCols / 64;
static_assert(kRankWords * 64 == core::kToeplitzCols);

using RankRows = std::vector<RankRow>;

[[nodiscard]] RankRows build_rank_rows(ByteView toeplitz) {
  RankRows rows(core::kToeplitzRows);
  for (std::size_t row = 0; row < core::kToeplitzRows; ++row) {
    for (std::size_t col = 0; col < core::kToeplitzCols; ++col) {
      const std::size_t source = core::kToeplitzCols - 1 + row - col;
      if (bit_at(toeplitz, source)) {
        rows[row][col / 64] |= (std::uint64_t{1} << (col % 64));
      }
    }
  }
  return rows;
}

[[nodiscard]] bool has_full_rank(RankRows rows) {
  std::size_t rank = 0;
  for (std::size_t col = 0; col < core::kToeplitzCols; ++col) {
    const std::uint64_t mask = std::uint64_t{1} << (col % 64);
    const std::size_t word = col / 64;
    std::size_t pivot = rank;
    while (pivot < rows.size() && (rows[pivot][word] & mask) == 0) {
      ++pivot;
    }
    if (pivot == rows.size()) {
      continue;
    }
    if (pivot != rank) {
      std::swap(rows[rank], rows[pivot]);
    }
    for (std::size_t row = rank + 1; row < rows.size(); ++row) {
      if ((rows[row][word] & mask) != 0) {
        for (std::size_t w = 0; w < kRankWords; ++w) {
          rows[row][w] ^= rows[rank][w];
        }
      }
    }
    ++rank;
    if (rank == rows.size()) {
      return true;
    }
  }
  return rank == rows.size();
}

}  // namespace

// HOLO-NC-1. T[i][j] = t[2047 + i - j]; the product bit is the parity of the
// selected x bits. Fixed loops and bitwise arithmetic keep it independent of x.
// constant-time
FixedBytes<core::kNoteMessageBytes> toeplitz_multiply(ByteView toeplitz, ByteView x) {
  FixedBytes<core::kNoteMessageBytes> product{};
  if (toeplitz.size() < kToeplitzBytes || x.size() != core::kCommitmentOpeningBytes) {
    return product;
  }
  for (std::size_t i = 0; i < core::kToeplitzRows; ++i) {
    unsigned int parity = 0;
    for (std::size_t j = 0; j < core::kToeplitzCols; ++j) {
      const std::size_t source = core::kToeplitzCols - 1 + i - j;
      const auto t_bit = static_cast<unsigned int>(bit_at(toeplitz, source));
      const auto x_bit = static_cast<unsigned int>(bit_at(x, j));
      parity ^= (t_bit & x_bit);
    }
    set_bit(core::view_of(product), i, parity);
  }
  return product;
}

bool toeplitz_full_rank(ByteView toeplitz) {
  if (toeplitz.size() < kToeplitzBytes) {
    return false;
  }
  return has_full_rank(build_rank_rows(toeplitz));
}

// HOLO-NC-2.
Result<Opening> fresh_opening() {
  Opening opening{};
  Status status = crypto::random_bytes(MutByteView{opening.seed.data(), kToeplitzBytes});
  if (!status) {
    return Result<Opening>::err(status.code(), status.error().message);
  }
  status = crypto::random_bytes(core::view_of(opening.x));
  if (!status) {
    return Result<Opening>::err(status.code(), status.error().message);
  }
  for (std::size_t i = 0; i < core::kNoteMessageBytes; ++i) {
    opening.seed[kToeplitzBOffset + i] = Byte{0};
  }
  return Result<Opening>::ok(opening);
}

// HOLO-NC-1.
Result<Commitment> open_note(const Note& note, const Opening& opening) {
  const auto message = committed_message(note);
  const auto product = toeplitz_multiply(toeplitz_bits(opening.seed), core::view_of(opening.x));

  Commitment commitment{};
  commitment.seed = opening.seed;
  for (std::size_t i = 0; i < core::kNoteMessageBytes; ++i) {
    commitment.seed[kToeplitzBOffset + i] = message[i] ^ product[i];
  }
  commitment.c = commitment_hash(opening);
  commitment.leaf = commitment_leaf(commitment.seed, commitment.c);
  return Result<Commitment>::ok(commitment);
}

Result<std::pair<Commitment, Opening>> commit_note(const Note& note) {
  auto opening = fresh_opening();
  if (!opening) {
    return Result<std::pair<Commitment, Opening>>::err(opening.code(), opening.error().message);
  }
  auto commitment = open_note(note, opening.value());
  if (!commitment) {
    return Result<std::pair<Commitment, Opening>>::err(commitment.code(),
                                                       commitment.error().message);
  }
  // The opening is s = T || b, so carry the filled-in b back to the caller.
  opening.value().seed = commitment.value().seed;
  return Result<std::pair<Commitment, Opening>>::ok(
      {std::move(commitment).value(), std::move(opening).value()});
}

// constant-time
Status verify_opening(const Note& note, const Opening& opening, const Commitment& commitment) {
  const auto message = committed_message(note);
  const auto product = toeplitz_multiply(toeplitz_bits(opening.seed), core::view_of(opening.x));
  const ByteView b = core::view_of(opening.seed).subspan(kToeplitzBOffset, core::kNoteMessageBytes);

  FixedBytes<core::kNoteMessageBytes> recovered{};
  for (std::size_t i = 0; i < core::kNoteMessageBytes; ++i) {
    recovered[i] = b[i] ^ product[i];
  }

  const auto computed_c = commitment_hash(opening);
  const auto computed_leaf = commitment_leaf(opening.seed, computed_c);
  const auto seed_ok = static_cast<unsigned int>(
      core::bytes_equal(core::view_of(opening.seed), core::view_of(commitment.seed)));
  const auto message_ok = static_cast<unsigned int>(
      core::bytes_equal(core::view_of(recovered), core::view_of(message)));
  const auto c_ok = static_cast<unsigned int>(
      core::bytes_equal(core::view_of(computed_c), core::view_of(commitment.c)));
  const auto leaf_ok = static_cast<unsigned int>(
      core::bytes_equal(core::view_of(computed_leaf), core::view_of(commitment.leaf)));

  if ((seed_ok & message_ok & c_ok & leaf_ok) == 0U) {
    return core::fail(ErrCode::InvalidProof, "note opening does not open commitment");
  }
  return Status::success();
}

FixedBytes<core::kHashBytes> commitment_hash(const Opening& opening) {
  return hash_parts(core::Tag::Cm, {core::view_of(opening.x)});
}

FixedBytes<core::kHashBytes> commitment_leaf(const FixedBytes<core::kCommitmentSeedBytes>& seed,
                                             const FixedBytes<core::kHashBytes>& c) {
  return hash_parts(core::Tag::Leaf, {core::view_of(seed), core::view_of(c)});
}

// HOLO-NC-3.
Result<FixedBytes<core::kRhoBytes>> derive_output_rho(const FixedBytes<core::kHashBytes>& nf1,
                                                      const FixedBytes<core::kHashBytes>& nf2,
                                                      std::uint8_t index, ByteView randomness) {
  if (randomness.size() != core::kRhoBytes) {
    return Result<FixedBytes<core::kRhoBytes>>::err(ErrCode::InvalidSize,
                                                    "rho randomness must be 64 bytes");
  }
  core::Writer writer;
  writer.bytes(core::view_of(nf1));
  writer.bytes(core::view_of(nf2));
  writer.u8(index);
  writer.bytes(randomness);
  return Result<FixedBytes<core::kRhoBytes>>::ok(
      crypto::sha3_512(core::Tag::Rho, ByteView{writer.data().data(), writer.data().size()}));
}

Result<FixedBytes<core::kRhoBytes>> derive_coinbase_rho(std::uint64_t height, std::uint8_t index,
                                                        ByteView randomness) {
  if (randomness.size() != core::kRhoBytes) {
    return Result<FixedBytes<core::kRhoBytes>>::err(ErrCode::InvalidSize,
                                                    "rho randomness must be 64 bytes");
  }
  core::Writer writer;
  writer.u64(height);
  writer.u8(index);
  writer.bytes(randomness);
  return Result<FixedBytes<core::kRhoBytes>>::ok(
      crypto::sha3_512(core::Tag::RhoCb, ByteView{writer.data().data(), writer.data().size()}));
}

// HOLO-NC-4.
// constant-time
Result<FixedBytes<core::kHashBytes>> nullifier(ByteView nk,
                                               const FixedBytes<core::kRhoBytes>& rho) {
  if (nk.size() != core::kKeyBytes) {
    return Result<FixedBytes<core::kHashBytes>>::err(ErrCode::InvalidSize,
                                                     "nullifier key must be 64 bytes");
  }
  const core::Bytes mac = crypto::kmac256(nk, core::Tag::Nf, core::view_of(rho), core::kHashBytes);
  if (mac.size() != core::kHashBytes) {
    return Result<FixedBytes<core::kHashBytes>>::err(ErrCode::CryptoFailure, "KMAC256 output size");
  }
  FixedBytes<core::kHashBytes> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = mac[i];
  }
  return Result<FixedBytes<core::kHashBytes>>::ok(out);
}

// HOLO-NC-3.
Result<FixedBytes<core::kRhoBytes>> fresh_dummy_rho() {
  FixedBytes<core::kRhoBytes> out{};
  const Status status = crypto::random_bytes(core::view_of(out));
  if (!status) {
    return Result<FixedBytes<core::kRhoBytes>>::err(status.code(), status.error().message);
  }
  return Result<FixedBytes<core::kRhoBytes>>::ok(out);
}

}  // namespace holocron::note
