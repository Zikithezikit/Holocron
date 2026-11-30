#pragma once
// Byte utilities: constant-time comparison, zeroization, hex.

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"

namespace holocron::core {

// Compares two byte ranges without early exit on the first difference.
// constant-time
[[nodiscard]] bool bytes_equal(ByteView a, ByteView b) noexcept;

// Overwrites secret material. The volatile writes keep the compiler from
// dropping the store.
void secure_zero(MutByteView bytes) noexcept;

[[nodiscard]] std::string to_hex(ByteView bytes);
[[nodiscard]] Result<Bytes> from_hex(std::string_view hex);

template <std::size_t N>
[[nodiscard]] ByteView view_of(const FixedBytes<N>& bytes) noexcept {
  return ByteView{bytes.data(), bytes.size()};
}

template <std::size_t N>
[[nodiscard]] MutByteView view_of(FixedBytes<N>& bytes) noexcept {
  return MutByteView{bytes.data(), bytes.size()};
}

template <std::size_t N>
[[nodiscard]] Result<FixedBytes<N>> fixed_from(ByteView bytes) {
  if (bytes.size() != N) {
    return Result<FixedBytes<N>>::err(ErrCode::InvalidSize, "expected fixed-size input");
  }
  FixedBytes<N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = bytes[i];
  }
  return Result<FixedBytes<N>>::ok(out);
}

template <std::size_t N>
[[nodiscard]] FixedBytes<N> fixed_from_unchecked(ByteView bytes) noexcept {
  FixedBytes<N> out{};
  for (std::size_t i = 0; i < N && i < bytes.size(); ++i) {
    out[i] = bytes[i];
  }
  return out;
}

// Copies a byte range into a new vector.
[[nodiscard]] Bytes copy_bytes(ByteView bytes);

}  // namespace holocron::core
