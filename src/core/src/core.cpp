#include "holocron/core/bytes.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace holocron::core {
namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

[[nodiscard]] int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

}  // namespace

bool bytes_equal(ByteView a, ByteView b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  unsigned char diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff = static_cast<unsigned char>(diff |
                                      (static_cast<unsigned char>(a[i]) ^
                                       static_cast<unsigned char>(b[i])));
  }
  return diff == 0;
}

void secure_zero(MutByteView bytes) noexcept {
  volatile Byte* p = bytes.data();
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    p[i] = Byte{0};
  }
}

std::string to_hex(ByteView bytes) {
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const Byte b : bytes) {
    const auto v = static_cast<unsigned char>(b);
    out.push_back(kHexDigits[v >> 4]);
    out.push_back(kHexDigits[v & 0x0FU]);
  }
  return out;
}

Result<Bytes> from_hex(std::string_view hex) {
  if (hex.size() % 2 != 0) {
    return Result<Bytes>::err(ErrCode::InvalidEncoding, "odd-length hex");
  }
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = hex_value(hex[2 * i]);
    const int lo = hex_value(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return Result<Bytes>::err(ErrCode::InvalidEncoding, "non-hex character");
    }
    out[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return Result<Bytes>::ok(std::move(out));
}

Bytes copy_bytes(ByteView bytes) { return Bytes{bytes.begin(), bytes.end()}; }

}  // namespace holocron::core
