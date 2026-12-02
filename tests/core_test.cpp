// Tests for the core vocabulary: tags, codecs, constant-time compare,
// zeroization and the result type.
#include "holocron/core/core.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/core/tags.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;

void test_tags_unique() {
  CHECK_EQ(core::detail::kTagTable.size(), static_cast<std::size_t>(31));
  for (std::size_t i = 0; i < core::detail::kTagTable.size(); ++i) {
    for (std::size_t j = i + 1; j < core::detail::kTagTable.size(); ++j) {
      CHECK(core::detail::kTagTable[i].text != core::detail::kTagTable[j].text);
    }
  }
  CHECK_EQ(core::tag_text(core::Tag::RhoCb), std::string("holocron/v1/rho-cb"));
  CHECK_EQ(core::tag_text(core::Tag::Kaiburr), std::string("holocron/v1/kaiburr"));
}

void test_writer_reader_roundtrip() {
  core::Writer writer;
  writer.u8(0x12);
  writer.u16(0x3456);
  writer.u32(0x789ABCDE);
  writer.u64(0x0123456789ABCDEFULL);
  writer.bytes(std::array<core::Byte, 2>{core::Byte{0xAA}, core::Byte{0xBB}});
  const auto encoded = writer.take();
  CHECK_EQ(encoded.size(), static_cast<std::size_t>(1 + 2 + 4 + 8 + 2));
  CHECK_EQ(std::to_integer<unsigned char>(encoded[0]), static_cast<unsigned char>(0x12));
  CHECK_EQ(std::to_integer<unsigned char>(encoded[1]), static_cast<unsigned char>(0x56));
  CHECK_EQ(std::to_integer<unsigned char>(encoded[2]), static_cast<unsigned char>(0x34));

  core::Reader reader{core::ByteView{encoded.data(), encoded.size()}};
  const auto u8 = reader.u8();
  const auto u16 = reader.u16();
  const auto u32 = reader.u32();
  const auto u64 = reader.u64();
  const auto rest = reader.take(2);
  CHECK(u8.ok() && u16.ok() && u32.ok() && u64.ok() && rest.ok());
  if (!(u8 && u16 && u32 && u64 && rest)) {
    return;
  }
  CHECK_EQ(u8.value(), static_cast<std::uint8_t>(0x12));
  CHECK_EQ(u16.value(), static_cast<std::uint16_t>(0x3456));
  CHECK_EQ(u32.value(), static_cast<std::uint32_t>(0x789ABCDE));
  CHECK_EQ(u64.value(), static_cast<std::uint64_t>(0x0123456789ABCDEFULL));
  CHECK_EQ(rest.value().size(), static_cast<std::size_t>(2));
  CHECK(reader.done());
}

void test_reader_rejects_truncation() {
  std::array<core::Byte, 3> input{};
  core::Reader reader{core::ByteView{input.data(), input.size()}};
  CHECK(reader.u32().code() == core::ErrCode::InvalidSize);
  CHECK(reader.u16().ok());
  CHECK(reader.u16().code() == core::ErrCode::InvalidSize);
}

void test_hex() {
  const auto bytes = core::from_hex("00ff10Ab");
  CHECK(bytes.ok());
  if (!bytes) {
    return;
  }
  CHECK_HEX(core::to_hex(core::ByteView{bytes.value().data(), bytes.value().size()}), "00ff10ab");
  CHECK(core::from_hex("abc").code() == core::ErrCode::InvalidEncoding);
  CHECK(core::from_hex("zz").code() == core::ErrCode::InvalidEncoding);
}

void test_constant_time_compare() {
  std::array<core::Byte, 3> a{core::Byte{1}, core::Byte{2}, core::Byte{3}};
  std::array<core::Byte, 3> b{core::Byte{1}, core::Byte{2}, core::Byte{3}};
  std::array<core::Byte, 3> c{core::Byte{1}, core::Byte{2}, core::Byte{4}};
  CHECK(core::bytes_equal(core::view_of(a), core::view_of(b)));
  CHECK(!core::bytes_equal(core::view_of(a), core::view_of(c)));
  CHECK(!core::bytes_equal(core::view_of(a), core::ByteView{}));
}

void test_result() {
  const auto good = core::Result<int>::ok(7);
  CHECK(good.ok() && good.value() == 7);
  const auto bad = core::Result<int>::err(core::ErrCode::InvalidSize, "short");
  CHECK(!bad.ok());
  CHECK_EQ(static_cast<int>(bad.error().code), static_cast<int>(core::ErrCode::InvalidSize));
  CHECK_EQ(std::string(bad.error().message), std::string("short"));
  CHECK(core::Status::success().ok());
  CHECK(!core::fail(core::ErrCode::InvalidProof).ok());
}

void test_secret_zeroizes() {
  core::SecretBytes secret{core::Bytes{core::Byte{1}, core::Byte{2}, core::Byte{3}}};
  CHECK_EQ(secret.size(), static_cast<std::size_t>(3));
  secret.clear();
  CHECK(secret.empty());
  CHECK_EQ(secret.size(), static_cast<std::size_t>(0));
}

void test_fixed_sizes() {
  CHECK_EQ(core::kNoteMessageBytes, core::kNoteValueBytes + core::kOwnerTagBytes + core::kRhoBytes);
  CHECK_EQ(core::kCommitmentSeedBytes,
           ((core::kToeplitzRows + 7) / 8) + ((core::kToeplitzBits + 7) / 8));
  CHECK_EQ(core::kTxPublicInputBytes, static_cast<std::size_t>(323));
  CHECK_EQ(core::kAddressBytes, core::kHashBytes + core::kProviderIdBytes + core::kInboxTokenBytes);
  CHECK_EQ(core::kAddressRecordBytes, static_cast<std::size_t>(1049081));
  CHECK_EQ(core::kDatacronPayloadBytes, core::kNoteValueBytes + core::kOwnerTagBytes +
                                            core::kRhoBytes + core::kCommitmentSeedBytes +
                                            core::kCommitmentOpeningBytes + core::kMemoBytes + 780);
}

}  // namespace

int main() {
  test_tags_unique();
  test_writer_reader_roundtrip();
  test_reader_rejects_truncation();
  test_hex();
  test_constant_time_compare();
  test_result();
  test_secret_zeroizes();
  test_fixed_sizes();
  return holocron::test::finish();
}
