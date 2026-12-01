#include "holocron/delivery/delivery.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace delivery = holocron::delivery;
using core::Byte;
using core::Bytes;
using core::ByteView;
using core::FixedBytes;

template <std::size_t N>
[[nodiscard]] FixedBytes<N> fill(std::uint8_t seed) {
  FixedBytes<N> out{};
  const core::MutByteView out_view = core::view_of(out);
  for (std::size_t i = 0; i < N; ++i) {
    out_view[i] = static_cast<Byte>((i * 31U + seed) & 0xFFU);
  }
  return out;
}

// The size and seed deliberately stay separate: callers read better this way.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
[[nodiscard]] Bytes pattern(std::size_t size, std::uint8_t seed) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<Byte>((i * 17U + seed) & 0xFFU);
  }
  return out;
}

[[nodiscard]] ByteView view(const Bytes& bytes) { return ByteView{bytes.data(), bytes.size()}; }

[[nodiscard]] delivery::Payload sample_payload(std::uint8_t seed) {
  delivery::Payload payload;
  payload.note.value = 12'345'678'901ULL;
  payload.note.owner_tag = fill<core::kOwnerTagBytes>(seed);
  payload.note.rho = fill<core::kRhoBytes>(static_cast<std::uint8_t>(seed + 1));
  payload.note.memo = fill<core::kMemoBytes>(static_cast<std::uint8_t>(seed + 2));
  payload.opening.seed = fill<core::kCommitmentSeedBytes>(static_cast<std::uint8_t>(seed + 3));
  payload.opening.x = fill<core::kCommitmentOpeningBytes>(static_cast<std::uint8_t>(seed + 4));
  return payload;
}

[[nodiscard]] delivery::KaiburrCiphertexts sample_ciphertexts(std::uint8_t seed) {
  delivery::KaiburrCiphertexts ciphertexts;
  ciphertexts.ct_mlkem = pattern(core::kMlKemCiphertextBytes, seed);
  ciphertexts.ct_mceliece =
      pattern(core::kMcelieceCiphertextBytes, static_cast<std::uint8_t>(seed + 1));
  ciphertexts.ct_x448 = pattern(core::kX448KeyBytes, static_cast<std::uint8_t>(seed + 2));
  return ciphertexts;
}

[[nodiscard]] Bytes sample_key(std::uint8_t seed) { return pattern(core::kHashBytes, seed); }

void test_payload_round_trip() {
  // HOLO-ND-3: the payload encodes to exactly 2,212 bytes.
  const delivery::Payload payload = sample_payload(11);
  auto encoded = payload.encode();
  CHECK(encoded.ok());
  CHECK_EQ(encoded.value().size(), core::kDatacronPayloadBytes);

  auto decoded = delivery::Payload::decode(view(encoded.value()));
  CHECK(decoded.ok());
  CHECK_EQ(decoded.value().note.value, payload.note.value);
  CHECK(core::bytes_equal(core::view_of(decoded.value().note.owner_tag),
                          core::view_of(payload.note.owner_tag)));
  CHECK(
      core::bytes_equal(core::view_of(decoded.value().note.rho), core::view_of(payload.note.rho)));
  CHECK(core::bytes_equal(core::view_of(decoded.value().note.memo),
                          core::view_of(payload.note.memo)));
  CHECK(core::bytes_equal(core::view_of(decoded.value().opening.seed),
                          core::view_of(payload.opening.seed)));
  CHECK(core::bytes_equal(core::view_of(decoded.value().opening.x),
                          core::view_of(payload.opening.x)));

  // Non-zero padding is structural: it is ignored, not rejected.
  Bytes padded = encoded.value();
  for (std::size_t i = delivery::kPayloadPaddingOffset; i < padded.size(); ++i) {
    padded[i] = Byte{0xA5};
  }
  auto padded_decoded = delivery::Payload::decode(view(padded));
  CHECK(padded_decoded.ok());
  CHECK_EQ(padded_decoded.value().note.value, payload.note.value);

  // Wrong payload sizes are rejected before any field is read.
  CHECK(
      !delivery::Payload::decode(view(encoded.value()).subspan(0, core::kDatacronPayloadBytes - 1))
           .ok());
  Bytes oversized = encoded.value();
  oversized.push_back(Byte{0});
  CHECK(!delivery::Payload::decode(view(oversized)).ok());
}

void test_seal_open() {
  const delivery::Payload payload = sample_payload(21);
  const delivery::KaiburrCiphertexts ciphertexts = sample_ciphertexts(31);
  const Bytes key = sample_key(41);

  auto sealed = delivery::seal(payload, ciphertexts, view(key));
  CHECK(sealed.ok());
  CHECK_EQ(sealed.value().size(), core::kDatacronBytes);
  CHECK_EQ(core::kDatacronBytes, std::size_t{4096});
  const ByteView sealed_view = core::view_of(sealed.value());
  CHECK_EQ(sealed_view[delivery::kVersionOffset], Byte{1});
  CHECK_EQ(sealed_view[delivery::kVersionOffset + 1], Byte{0});

  auto opened = delivery::open(core::view_of(sealed.value()), view(key));
  CHECK(opened.ok());
  CHECK_EQ(opened.value().note.value, payload.note.value);
  CHECK(core::bytes_equal(core::view_of(opened.value().note.owner_tag),
                          core::view_of(payload.note.owner_tag)));
  CHECK(core::bytes_equal(core::view_of(opened.value().opening.seed),
                          core::view_of(payload.opening.seed)));

  // Tampered ciphertext.
  auto bad_ciphertext = sealed.value();
  core::view_of(bad_ciphertext)[delivery::kCiphertextOffset + 17] ^= Byte{0x01};
  CHECK(!delivery::open(core::view_of(bad_ciphertext), view(key)).ok());

  // Tampered tag.
  auto bad_tag = sealed.value();
  core::view_of(bad_tag)[delivery::kTagOffset + core::kHashBytes - 1] ^= Byte{0x80};
  CHECK(!delivery::open(core::view_of(bad_tag), view(key)).ok());

  // Tampered version.
  auto bad_version = sealed.value();
  core::view_of(bad_version)[delivery::kVersionOffset] = Byte{2};
  CHECK(!delivery::open(core::view_of(bad_version), view(key)).ok());

  // Truncated and oversized Datacrons.
  CHECK(
      !delivery::open(core::view_of(sealed.value()).subspan(0, core::kDatacronBytes - 1), view(key))
           .ok());
  Bytes oversized(core::view_of(sealed.value()).begin(), core::view_of(sealed.value()).end());
  oversized.push_back(Byte{0});
  CHECK(!delivery::open(view(oversized), view(key)).ok());

  // Wrong key.
  const Bytes wrong_key = sample_key(42);
  CHECK(!delivery::open(core::view_of(sealed.value()), view(wrong_key)).ok());

  // Every ciphertext is covered by the tag.
  auto ct1_changed = ciphertexts;
  ct1_changed.ct_mlkem[0] ^= Byte{0x01};
  auto ct1_sealed = delivery::seal(payload, ct1_changed, view(key));
  CHECK(ct1_sealed.ok());
  CHECK(!core::bytes_equal(
      core::view_of(sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes),
      core::view_of(ct1_sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes)));

  auto ct2_changed = ciphertexts;
  ct2_changed.ct_mceliece[5] ^= Byte{0x02};
  auto ct2_sealed = delivery::seal(payload, ct2_changed, view(key));
  CHECK(ct2_sealed.ok());
  CHECK(!core::bytes_equal(
      core::view_of(sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes),
      core::view_of(ct2_sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes)));

  auto ct3_changed = ciphertexts;
  ct3_changed.ct_x448[9] ^= Byte{0x04};
  auto ct3_sealed = delivery::seal(payload, ct3_changed, view(key));
  CHECK(ct3_sealed.ok());
  CHECK(!core::bytes_equal(
      core::view_of(sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes),
      core::view_of(ct3_sealed.value()).subspan(delivery::kTagOffset, core::kHashBytes)));
}

void test_kaiburr() {
  // HOLO-ND-1.
  std::array<Bytes, 3> secrets{pattern(32, 51), pattern(32, 52), pattern(56, 53)};
  std::array<Bytes, 3> ciphertexts{pattern(core::kMlKemCiphertextBytes, 54),
                                   pattern(core::kMcelieceCiphertextBytes, 55),
                                   pattern(core::kX448KeyBytes, 56)};
  const Bytes record_hash = pattern(core::kHashBytes, 57);

  auto views = [](const std::array<Bytes, 3>& parts) {
    return std::array<ByteView, 3>{view(parts[0]), view(parts[1]), view(parts[2])};
  };

  auto baseline = delivery::kaiburr_key(views(secrets), views(ciphertexts), view(record_hash));
  CHECK(baseline.ok());
  CHECK_EQ(baseline.value().size(), core::kHashBytes);

  auto again = delivery::kaiburr_key(views(secrets), views(ciphertexts), view(record_hash));
  CHECK(again.ok());
  CHECK(core::bytes_equal(core::view_of(baseline.value()), core::view_of(again.value())));

  for (std::size_t i = 0; i < 3; ++i) {
    auto changed_secrets = secrets;
    changed_secrets.at(i) =
        pattern(changed_secrets.at(i).size(), static_cast<std::uint8_t>(70 + i));
    auto key = delivery::kaiburr_key(views(changed_secrets), views(ciphertexts), view(record_hash));
    CHECK(key.ok());
    CHECK(!core::bytes_equal(core::view_of(baseline.value()), core::view_of(key.value())));

    auto changed_ciphertexts = ciphertexts;
    changed_ciphertexts.at(i) =
        pattern(changed_ciphertexts.at(i).size(), static_cast<std::uint8_t>(80 + i));
    auto ct_key =
        delivery::kaiburr_key(views(secrets), views(changed_ciphertexts), view(record_hash));
    CHECK(ct_key.ok());
    CHECK(!core::bytes_equal(core::view_of(baseline.value()), core::view_of(ct_key.value())));
  }

  Bytes changed_record = record_hash;
  changed_record[0] ^= Byte{0x01};
  auto record_key = delivery::kaiburr_key(views(secrets), views(ciphertexts), view(changed_record));
  CHECK(record_key.ok());
  CHECK(!core::bytes_equal(core::view_of(baseline.value()), core::view_of(record_key.value())));

  auto short_record = delivery::kaiburr_key(views(secrets), views(ciphertexts),
                                            view(record_hash).subspan(0, core::kHashBytes - 1));
  CHECK(!short_record.ok());
  CHECK_EQ(short_record.code(), core::ErrCode::InvalidSize);

  auto empty_secret =
      delivery::kaiburr_key(std::array<ByteView, 3>{ByteView{}, view(secrets[1]), view(secrets[2])},
                            views(ciphertexts), view(record_hash));
  CHECK(!empty_secret.ok());

  auto empty_ciphertext = delivery::kaiburr_key(
      views(secrets),
      std::array<ByteView, 3>{ByteView{}, view(ciphertexts[1]), view(ciphertexts[2])},
      view(record_hash));
  CHECK(!empty_ciphertext.ok());
}

void test_acknowledgements() {
  // HOLO-ND-10.
  const Bytes key = sample_key(91);
  auto id = delivery::ack_id(view(key));
  auto id_again = delivery::ack_id(view(key));
  auto receipt = delivery::ack(view(key));
  auto receipt_again = delivery::ack(view(key));

  CHECK(id.ok());
  CHECK(id_again.ok());
  CHECK(receipt.ok());
  CHECK(receipt_again.ok());
  CHECK_EQ(id.value().size(), std::size_t{32});
  CHECK_EQ(receipt.value().size(), std::size_t{32});
  CHECK(core::bytes_equal(core::view_of(id.value()), core::view_of(id_again.value())));
  CHECK(core::bytes_equal(core::view_of(receipt.value()), core::view_of(receipt_again.value())));
  CHECK(!core::bytes_equal(core::view_of(id.value()), core::view_of(receipt.value())));

  const Bytes other_key = sample_key(92);
  auto other_id = delivery::ack_id(view(other_key));
  auto other_receipt = delivery::ack(view(other_key));
  CHECK(other_id.ok());
  CHECK(other_receipt.ok());
  CHECK(!core::bytes_equal(core::view_of(id.value()), core::view_of(other_id.value())));
  CHECK(!core::bytes_equal(core::view_of(receipt.value()), core::view_of(other_receipt.value())));

  CHECK(!delivery::ack_id(view(key).subspan(0, core::kHashBytes - 1)).ok());
  CHECK(!delivery::ack(view(key).subspan(0, core::kHashBytes - 1)).ok());
}

void test_static_checks() {
  // HOLO-ND-6(a): the owner tag must match the receiving address.
  delivery::Payload payload = sample_payload(101);
  const auto owner = payload.note.owner_tag;

  // T[i][j] = t[2047 + i - j]. Setting t[2040..2047] leaves ones on the
  // diagonal and just above it, so T has full row rank.
  payload.opening.seed.fill(Byte{0});
  const core::MutByteView seed_view = core::view_of(payload.opening.seed);
  seed_view[2047 / 8] = Byte{0xFF};
  CHECK(delivery::check_payload_static(payload, owner).ok());

  auto wrong_owner = fill<core::kOwnerTagBytes>(102);
  const auto wrong_owner_status = delivery::check_payload_static(payload, wrong_owner);
  CHECK(!wrong_owner_status.ok());
  CHECK_EQ(wrong_owner_status.code(), core::ErrCode::PolicyRejection);

  // HOLO-ND-6(e): an all-zero T has rank zero and must be rejected.
  delivery::Payload low_rank = payload;
  low_rank.opening.seed.fill(Byte{0});
  CHECK(!delivery::check_payload_static(low_rank, owner).ok());
}

}  // namespace

int main() {
  test_payload_round_trip();
  test_seal_open();
  test_kaiburr();
  test_acknowledgements();
  test_static_checks();
  return holocron::test::finish();
}
