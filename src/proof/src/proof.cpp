#include "holocron/proof/proof.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::proof {
namespace {

using core::Bytes;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::kHashBytes;
using core::Result;
using core::Status;

// Statement::encode layout: anchor || nf_1 || nf_2 || leaf_1 || leaf_2 ||
// sighash || fee, fee as a little-endian u64.
constexpr std::size_t kStatementBytes = (6 * kHashBytes) + 8;
static_assert(kStatementBytes == 392, "statement encoding is 392 bytes");

// PaddedProof layout: 4-byte little-endian encoded length, encoded proof, zero
// fill to kTxProofBytes (HOLO-PF-5).
constexpr std::size_t kLengthPrefixBytes = 4;
static_assert(core::kTxProofBytes > kLengthPrefixBytes, "proof blob holds a length prefix");
inline constexpr std::size_t kMaxPayloadBytes = core::kTxProofBytes - kLengthPrefixBytes;

Result<FixedBytes<kHashBytes>> read_hash(core::Reader& reader) {
  const auto raw = reader.take(kHashBytes);
  if (!raw) {
    return Result<FixedBytes<kHashBytes>>::err(ErrCode::InvalidSize, "truncated statement");
  }
  FixedBytes<kHashBytes> out{};
  std::copy(raw.value().begin(), raw.value().end(), out.begin());
  return Result<FixedBytes<kHashBytes>>::ok(out);
}

// Reads the encoded length from the start of a padded proof.
Result<std::size_t> read_length(ByteView padded) {
  if (padded.size() < kLengthPrefixBytes) {
    return Result<std::size_t>::err(ErrCode::InvalidSize, "missing length prefix");
  }
  core::Reader reader{padded};
  const auto length = reader.u32();
  if (!length) {
    return Result<std::size_t>::err(ErrCode::InvalidSize, "missing length prefix");
  }
  return Result<std::size_t>::ok(static_cast<std::size_t>(length.value()));
}

}  // namespace

// HOLO-PF-1.
Bytes Statement::encode() const {
  core::Writer writer;
  writer.bytes(core::view_of(anchor));
  writer.bytes(core::view_of(nf1));
  writer.bytes(core::view_of(nf2));
  writer.bytes(core::view_of(leaf1));
  writer.bytes(core::view_of(leaf2));
  writer.bytes(core::view_of(sighash));
  writer.u64(fee);
  return writer.take();
}

// HOLO-PF-1.
Result<Statement> Statement::decode(ByteView bytes) {
  if (bytes.size() != kStatementBytes) {
    return Result<Statement>::err(ErrCode::InvalidSize, "statement must be 392 bytes");
  }

  core::Reader reader{bytes};
  const auto anchor = read_hash(reader);
  const auto nf1 = read_hash(reader);
  const auto nf2 = read_hash(reader);
  const auto leaf1 = read_hash(reader);
  const auto leaf2 = read_hash(reader);
  const auto sighash = read_hash(reader);
  const auto fee = reader.u64();
  if (!anchor || !nf1 || !nf2 || !leaf1 || !leaf2 || !sighash || !fee) {
    return Result<Statement>::err(ErrCode::InvalidSize, "truncated statement");
  }
  if (!reader.done()) {
    return Result<Statement>::err(ErrCode::InvalidSize, "trailing statement bytes");
  }

  Statement out;
  out.anchor = anchor.value();
  out.nf1 = nf1.value();
  out.nf2 = nf2.value();
  out.leaf1 = leaf1.value();
  out.leaf2 = leaf2.value();
  out.sighash = sighash.value();
  out.fee = fee.value();
  return Result<Statement>::ok(out);
}

// HOLO-PF-5.
Status check_padded_size(ByteView proof) noexcept {
  if (proof.size() != core::kTxProofBytes) {
    return core::fail(ErrCode::InvalidSize, "proof must be kTxProofBytes");
  }
  return Status::success();
}

// HOLO-PF-5: a length prefix and zero padding, never truncation.
Result<PaddedProof> pad(ByteView encoded) {
  if (encoded.size() > kMaxPayloadBytes) {
    return Result<PaddedProof>::err(ErrCode::OutOfRange, "proof too large to pad");
  }

  core::Writer writer;
  writer.u32(static_cast<std::uint32_t>(encoded.size()));
  writer.bytes(encoded);
  writer.zeros(core::kTxProofBytes - writer.size());

  PaddedProof padded{writer.take()};
  const auto length = read_length(ByteView{padded.bytes.data(), padded.bytes.size()});
  if (!length || length.value() != encoded.size()) {
    return Result<PaddedProof>::err(ErrCode::InvalidState, "padded proof length mismatch");
  }
  return Result<PaddedProof>::ok(std::move(padded));
}

// HOLO-PF-1: binds the sighash that is a statement field into the
// Fiat-Shamir transcript.
FixedBytes<kHashBytes> transcript_initial(const Statement& statement) {
  const Bytes encoded = statement.encode();
  return crypto::sha3_512(core::Tag::Sighash, ByteView{encoded.data(), encoded.size()});
}

// HOLO-PF-4: in-proof Merkle commitments use SHA3-512. Child spans are hashed
// as given; no length is imposed here.
FixedBytes<kHashBytes> merkle_node(ByteView left, ByteView right) {
  return crypto::sha3_512(core::Tag::Node, {left, right});
}

}  // namespace holocron::proof
