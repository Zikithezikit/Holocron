#include <openssl/crypto.h>

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "holocron/core/bytes.hpp"

namespace holocron::core {
namespace {

constexpr std::array<char, 16> kHexDigits{'0', '1', '2', '3', '4', '5', '6', '7',
                                          '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

[[nodiscard]] std::optional<unsigned int> hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return static_cast<unsigned int>(c - '0');
  }
  if (c >= 'a' && c <= 'f') {
    return static_cast<unsigned int>(c - 'a' + 10);
  }
  if (c >= 'A' && c <= 'F') {
    return static_cast<unsigned int>(c - 'A' + 10);
  }
  return std::nullopt;
}

}  // namespace

bool bytes_equal(ByteView a, ByteView b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  unsigned int diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff |= std::to_integer<unsigned int>(a[i]) ^ std::to_integer<unsigned int>(b[i]);
  }
  return diff == 0;
}

void secure_zero(MutByteView bytes) noexcept {
  // OPENSSL_cleanse is guaranteed not to be removed by the compiler, so this
  // does not depend on a volatile pointer or pointer arithmetic.
  OPENSSL_cleanse(bytes.data(), bytes.size());
}

std::string to_hex(ByteView bytes) {
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (const Byte b : bytes) {
    const auto value = std::to_integer<unsigned int>(b);
    out.push_back(kHexDigits[static_cast<std::size_t>(value >> 4U)]);
    out.push_back(kHexDigits[static_cast<std::size_t>(value & 0x0FU)]);
  }
  return out;
}

Result<Bytes> from_hex(std::string_view hex) {
  if (hex.size() % 2 != 0) {
    return Result<Bytes>::err(ErrCode::InvalidEncoding, "odd-length hex");
  }
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const auto hi = hex_value(hex[2 * i]);
    const auto lo = hex_value(hex[(2 * i) + 1]);
    if (!hi.has_value() || !lo.has_value()) {
      return Result<Bytes>::err(ErrCode::InvalidEncoding, "non-hex character");
    }
    out[i] = static_cast<Byte>((hi.value() << 4U) | lo.value());
  }
  return Result<Bytes>::ok(std::move(out));
}

Bytes copy_bytes(ByteView bytes) { return Bytes{bytes.begin(), bytes.end()}; }

}  // namespace holocron::core
