#include "holocron/delivery/delivery.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::delivery {
namespace {

using core::Byte;
using core::Bytes;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::Result;

inline constexpr std::size_t kEncKeyBytes = 32;
inline constexpr std::size_t kPayloadPaddingBytes = 780;

[[nodiscard]] FixedBytes<2> encode_version(std::uint16_t version) noexcept {
  FixedBytes<2> out{};
  const unsigned int wide = version;
  out[0] = static_cast<Byte>(wide & 0xFFU);
  out[1] = static_cast<Byte>((wide >> 8U) & 0xFFU);
  return out;
}

}  // namespace

Result<Bytes> Payload::encode() const {
  // HOLO-ND-3: the decrypted payload is fixed at 2,212 bytes.
  core::Writer writer;
  writer.u64(note.value);
  writer.bytes(core::view_of(note.owner_tag));
  writer.bytes(core::view_of(note.rho));
  writer.bytes(core::view_of(opening.seed));
  writer.bytes(core::view_of(opening.x));
  writer.bytes(core::view_of(note.memo));
  writer.zeros(kPayloadPaddingBytes);
  if (writer.size() != core::kDatacronPayloadBytes) {
    return Result<Bytes>::err(ErrCode::InvalidSize, "payload length");
  }
  return Result<Bytes>::ok(writer.take());
}

Result<Payload> Payload::decode(ByteView bytes) {
  if (bytes.size() != core::kDatacronPayloadBytes) {
    return Result<Payload>::err(ErrCode::InvalidSize, "payload must be 2,212 bytes");
  }
  core::Reader reader{bytes};
  Payload payload;

  auto value = reader.u64();
  if (!value) {
    return Result<Payload>::err(value.code(), "payload value");
  }
  payload.note.value = value.value();

  auto owner_tag = reader.take(core::kOwnerTagBytes);
  if (!owner_tag) {
    return Result<Payload>::err(owner_tag.code(), "payload owner tag");
  }
  payload.note.owner_tag = core::fixed_from_unchecked<core::kOwnerTagBytes>(owner_tag.value());

  auto rho = reader.take(core::kRhoBytes);
  if (!rho) {
    return Result<Payload>::err(rho.code(), "payload rho");
  }
  payload.note.rho = core::fixed_from_unchecked<core::kRhoBytes>(rho.value());

  auto seed = reader.take(core::kCommitmentSeedBytes);
  if (!seed) {
    return Result<Payload>::err(seed.code(), "payload commitment seed");
  }
  payload.opening.seed = core::fixed_from_unchecked<core::kCommitmentSeedBytes>(seed.value());

  auto x = reader.take(core::kCommitmentOpeningBytes);
  if (!x) {
    return Result<Payload>::err(x.code(), "payload commitment opening");
  }
  payload.opening.x = core::fixed_from_unchecked<core::kCommitmentOpeningBytes>(x.value());

  auto memo = reader.take(core::kMemoBytes);
  if (!memo) {
    return Result<Payload>::err(memo.code(), "payload memo");
  }
  payload.note.memo = core::fixed_from_unchecked<core::kMemoBytes>(memo.value());

  // The padding is structural, not authenticated content: any bytes are
  // accepted so long as the length is exact.
  auto padding = reader.take(kPayloadPaddingBytes);
  if (!padding) {
    return Result<Payload>::err(padding.code(), "payload padding");
  }
  if (!reader.done()) {
    return Result<Payload>::err(ErrCode::InvalidSize, "trailing payload bytes");
  }
  return Result<Payload>::ok(payload);
}

Result<FixedBytes<core::kHashBytes>> kaiburr_key(const std::array<ByteView, 3>& shared_secrets,
                                                 const std::array<ByteView, 3>& ciphertexts,
                                                 ByteView record_hash) {
  // HOLO-ND-1. Every component must be present: omitting a KEM leg would
  // weaken the combiner to its strongest remaining component.
  for (const auto& secret : shared_secrets) {
    if (secret.empty()) {
      return Result<FixedBytes<core::kHashBytes>>::err(ErrCode::InvalidSize, "empty shared secret");
    }
  }
  for (const auto& ciphertext : ciphertexts) {
    if (ciphertext.empty()) {
      return Result<FixedBytes<core::kHashBytes>>::err(ErrCode::InvalidSize, "empty ciphertext");
    }
  }
  if (record_hash.size() != core::kHashBytes) {
    return Result<FixedBytes<core::kHashBytes>>::err(ErrCode::InvalidSize,
                                                     "record hash must be 64 bytes");
  }

  const Bytes key = crypto::shake256(core::Tag::Kaiburr,
                                     {shared_secrets[0], shared_secrets[1], shared_secrets[2],
                                      ciphertexts[0], ciphertexts[1], ciphertexts[2], record_hash},
                                     core::kHashBytes);
  auto fixed = core::fixed_from<core::kHashBytes>(ByteView{key.data(), key.size()});
  if (!fixed) {
    return Result<FixedBytes<core::kHashBytes>>::err(fixed.code(), "Kaiburr key length");
  }
  return fixed;
}

Result<FixedBytes<core::kDatacronBytes>> seal(const Payload& payload,
                                              const KaiburrCiphertexts& ciphertexts,
                                              ByteView kaiburr_key) {
  // HOLO-ND-2, HOLO-ND-3.
  if (kaiburr_key.size() != core::kHashBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::InvalidSize,
                                                         "Kaiburr key must be 64 bytes");
  }
  if (ciphertexts.ct_mlkem.size() != core::kMlKemCiphertextBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::InvalidSize,
                                                         "ML-KEM ciphertext length");
  }
  if (ciphertexts.ct_mceliece.size() != core::kMcelieceCiphertextBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::InvalidSize,
                                                         "McEliece ciphertext length");
  }
  if (ciphertexts.ct_x448.size() != core::kX448KeyBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::InvalidSize,
                                                         "X448 ciphertext length");
  }

  auto encoded = payload.encode();
  if (!encoded) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(encoded.code(), "payload encoding");
  }
  const ByteView plaintext{encoded.value().data(), encoded.value().size()};

  // enc_key = KMAC(K, tag("enc"), 32); ChaCha20 with a zero nonce. Each K
  // encrypts exactly one message because every Datacron uses fresh KEM
  // encapsulations (HOLO-ND-11).
  const core::SecretBytes enc_key{
      crypto::kmac256(kaiburr_key, core::Tag::Enc, ByteView{}, kEncKeyBytes)};
  if (enc_key.size() != kEncKeyBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::CryptoFailure,
                                                         "encryption key length");
  }
  auto ciphertext = crypto::chacha20_zero_nonce(enc_key.view(), plaintext);
  if (!ciphertext) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ciphertext.code(), "payload encryption");
  }
  if (ciphertext.value().size() != core::kDatacronPayloadBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::CryptoFailure,
                                                         "ciphertext length");
  }

  const FixedBytes<2> version = encode_version(kDatacronVersion);
  const ByteView version_view = core::view_of(version);
  const ByteView ct1{ciphertexts.ct_mlkem.data(), ciphertexts.ct_mlkem.size()};
  const ByteView ct2{ciphertexts.ct_mceliece.data(), ciphertexts.ct_mceliece.size()};
  const ByteView ct3{ciphertexts.ct_x448.data(), ciphertexts.ct_x448.size()};
  const ByteView encrypted{ciphertext.value().data(), ciphertext.value().size()};

  // tag = KMAC(K, tag("aead") || ver || ct_1 || ct_2 || ct_3 || ciphertext, 64).
  const Bytes tag = crypto::kmac256(kaiburr_key, core::Tag::Aead,
                                    {version_view, ct1, ct2, ct3, encrypted}, core::kHashBytes);
  if (tag.size() != core::kHashBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::CryptoFailure, "tag length");
  }

  core::Writer writer;
  writer.bytes(version_view);
  writer.bytes(ct1);
  writer.bytes(ct2);
  writer.bytes(ct3);
  writer.bytes(encrypted);
  writer.bytes(ByteView{tag.data(), tag.size()});
  if (writer.size() != core::kDatacronBytes) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(ErrCode::InvalidSize, "datacron length");
  }
  auto datacron =
      core::fixed_from<core::kDatacronBytes>(ByteView{writer.data().data(), writer.data().size()});
  if (!datacron) {
    return Result<FixedBytes<core::kDatacronBytes>>::err(datacron.code(), "datacron length");
  }
  return datacron;
}

Result<Payload> open(ByteView datacron, ByteView kaiburr_key) {
  // HOLO-ND-2: authenticate the whole header before decrypting.
  if (datacron.size() != core::kDatacronBytes) {
    return Result<Payload>::err(ErrCode::InvalidSize, "datacron must be 4,096 bytes");
  }
  if (kaiburr_key.size() != core::kHashBytes) {
    return Result<Payload>::err(ErrCode::InvalidSize, "Kaiburr key must be 64 bytes");
  }

  const ByteView version = datacron.subspan(kVersionOffset, 2);
  const FixedBytes<2> expected_version = encode_version(kDatacronVersion);
  if (!core::bytes_equal(version, core::view_of(expected_version))) {
    return Result<Payload>::err(ErrCode::InvalidVersion, "unsupported datacron version");
  }

  const ByteView ct1 = datacron.subspan(kCt1Offset, core::kMlKemCiphertextBytes);
  const ByteView ct2 = datacron.subspan(kCt2Offset, core::kMcelieceCiphertextBytes);
  const ByteView ct3 = datacron.subspan(kCt3Offset, core::kX448KeyBytes);
  const ByteView ciphertext = datacron.subspan(kCiphertextOffset, core::kDatacronPayloadBytes);
  const ByteView tag = datacron.subspan(kTagOffset, core::kHashBytes);

  // constant-time tag check first: a failed tag reveals nothing about the
  // plaintext and no decryption work is done.
  if (!crypto::verify_kmac256(kaiburr_key, core::Tag::Aead, {version, ct1, ct2, ct3, ciphertext},
                              tag)) {
    return Result<Payload>::err(ErrCode::InvalidProof, "datacron authentication failed");
  }

  const core::SecretBytes enc_key{
      crypto::kmac256(kaiburr_key, core::Tag::Enc, ByteView{}, kEncKeyBytes)};
  if (enc_key.size() != kEncKeyBytes) {
    return Result<Payload>::err(ErrCode::CryptoFailure, "encryption key length");
  }
  auto plaintext = crypto::chacha20_zero_nonce(enc_key.view(), ciphertext);
  if (!plaintext) {
    return Result<Payload>::err(plaintext.code(), "payload decryption");
  }
  return Payload::decode(ByteView{plaintext.value().data(), plaintext.value().size()});
}

Result<FixedBytes<32>> ack_id(ByteView kaiburr_key) {
  // HOLO-ND-10: ack_id = KMAC(K, tag("ack-id"), 32).
  if (kaiburr_key.size() != core::kHashBytes) {
    return Result<FixedBytes<32>>::err(ErrCode::InvalidSize, "Kaiburr key must be 64 bytes");
  }
  const Bytes out = crypto::kmac256(kaiburr_key, core::Tag::AckId, ByteView{}, 32);
  auto fixed = core::fixed_from<32>(ByteView{out.data(), out.size()});
  if (!fixed) {
    return Result<FixedBytes<32>>::err(fixed.code(), "ack id length");
  }
  return fixed;
}

Result<FixedBytes<32>> ack(ByteView kaiburr_key) {
  // HOLO-ND-10: ack = KMAC(K, tag("ack"), 32).
  if (kaiburr_key.size() != core::kHashBytes) {
    return Result<FixedBytes<32>>::err(ErrCode::InvalidSize, "Kaiburr key must be 64 bytes");
  }
  const Bytes out = crypto::kmac256(kaiburr_key, core::Tag::Ack, ByteView{}, 32);
  auto fixed = core::fixed_from<32>(ByteView{out.data(), out.size()});
  if (!fixed) {
    return Result<FixedBytes<32>>::err(fixed.code(), "ack length");
  }
  return fixed;
}

core::Status check_payload_static(const Payload& payload,
                                  const core::FixedBytes<core::kOwnerTagBytes>& address_owner_tag) {
  // HOLO-ND-6(a): the owner tag must match the receiving address.
  if (!core::bytes_equal(core::view_of(payload.note.owner_tag), core::view_of(address_owner_tag))) {
    return core::fail(ErrCode::PolicyRejection, "owner tag mismatch");
  }
  // HOLO-ND-6(e): the Toeplitz matrix T in the opening must have full rank.
  const ByteView toeplitz = core::view_of(payload.opening.seed).subspan(0, note::kToeplitzBytes);
  if (!note::toeplitz_full_rank(toeplitz)) {
    return core::fail(ErrCode::PolicyRejection, "commitment matrix is not full rank");
  }
  return core::Status::success();
}

}  // namespace holocron::delivery
