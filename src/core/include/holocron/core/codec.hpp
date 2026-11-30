#pragma once
// Little-endian codec for untrusted byte strings. Parsing never asserts on
// input; every read is length-checked (see CLAUDE.md).

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::core {

class Writer {
 public:
  void u8(std::uint8_t value) { buf_.push_back(static_cast<Byte>(value)); }
  void u16(std::uint16_t value) {
    for (int shift = 0; shift < 16; shift += 8) {
      buf_.push_back(static_cast<Byte>((static_cast<unsigned int>(value) >> static_cast<unsigned int>(shift)) & 0xFFU));
    }
  }
  void u32(std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) {
      buf_.push_back(static_cast<Byte>((static_cast<unsigned int>(value) >> static_cast<unsigned int>(shift)) & 0xFFU));
    }
  }
  void u64(std::uint64_t value) {
    for (int shift = 0; shift < 64; shift += 8) {
      buf_.push_back(static_cast<Byte>((value >> static_cast<unsigned int>(shift)) & 0xFFU));
    }
  }
  void bytes(ByteView value) { buf_.insert(buf_.end(), value.begin(), value.end()); }
  void zeros(std::size_t count) { buf_.insert(buf_.end(), count, Byte{0}); }

  [[nodiscard]] const Bytes& data() const noexcept { return buf_; }
  [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
  [[nodiscard]] Bytes take() { return std::move(buf_); }

 private:
  Bytes buf_;
};

class Reader {
 public:
  explicit Reader(ByteView input) : input_(input) {}

  [[nodiscard]] Result<std::uint8_t> u8() {
    if (remaining() < 1) {
      return Result<std::uint8_t>::err(ErrCode::InvalidSize, "truncated input");
    }
    const auto value = static_cast<std::uint8_t>(input_[pos_]);
    ++pos_;
    return Result<std::uint8_t>::ok(value);
  }

  [[nodiscard]] Result<std::uint16_t> u16() {
    auto bytes = take(2);
    if (!bytes) {
      return Result<std::uint16_t>::err(bytes.code(), "truncated input");
    }
    std::uint16_t value = 0;
    for (std::size_t i = 0; i < 2; ++i) {
      value = static_cast<std::uint16_t>(value |
                                         static_cast<std::uint16_t>(
                                             static_cast<std::uint16_t>(bytes.value()[i]) << (8 * i)));
    }
    return Result<std::uint16_t>::ok(value);
  }

  [[nodiscard]] Result<std::uint32_t> u32() {
    auto bytes = take(4);
    if (!bytes) {
      return Result<std::uint32_t>::err(bytes.code(), "truncated input");
    }
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      value |= static_cast<std::uint32_t>(bytes.value()[i]) << (8 * i);
    }
    return Result<std::uint32_t>::ok(value);
  }

  [[nodiscard]] Result<std::uint64_t> u64() {
    auto bytes = take(8);
    if (!bytes) {
      return Result<std::uint64_t>::err(bytes.code(), "truncated input");
    }
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      value |= static_cast<std::uint64_t>(bytes.value()[i]) << (8 * i);
    }
    return Result<std::uint64_t>::ok(value);
  }

  [[nodiscard]] Result<ByteView> take(std::size_t count) {
    if (count > remaining()) {
      return Result<ByteView>::err(ErrCode::InvalidSize, "truncated input");
    }
    const ByteView out = input_.subspan(pos_, count);
    pos_ += count;
    return Result<ByteView>::ok(out);
  }

  [[nodiscard]] std::size_t remaining() const noexcept { return input_.size() - pos_; }
  [[nodiscard]] bool done() const noexcept { return remaining() == 0; }
  [[nodiscard]] std::size_t position() const noexcept { return pos_; }

 private:
  ByteView input_;
  std::size_t pos_{0};
};

}  // namespace holocron::core
