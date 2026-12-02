#pragma once
// Shared command-line helpers for the node and wallet binaries.
//
// Input parsing returns errors as values; the binaries never rely on stream
// exceptions for user input. Hex input may be passed as an argument or, with
// "-", read as one line from standard input.

#include <cstdint>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/result.hpp"

namespace holocron::app {

inline constexpr int kExitOk = 0;
inline constexpr int kExitFailure = 1;
inline constexpr int kExitUsage = 2;

[[nodiscard]] inline std::string_view error_name(core::ErrCode code) noexcept {
  switch (code) {
    case core::ErrCode::Ok:
      return "ok";
    case core::ErrCode::InvalidSize:
      return "invalid-size";
    case core::ErrCode::InvalidEncoding:
      return "invalid-encoding";
    case core::ErrCode::InvalidVersion:
      return "invalid-version";
    case core::ErrCode::InvalidArgument:
      return "invalid-argument";
    case core::ErrCode::OutOfRange:
      return "out-of-range";
    case core::ErrCode::NotFound:
      return "not-found";
    case core::ErrCode::Duplicate:
      return "duplicate";
    case core::ErrCode::Expired:
      return "expired";
    case core::ErrCode::AlreadySpent:
      return "already-spent";
    case core::ErrCode::InvalidAnchor:
      return "invalid-anchor";
    case core::ErrCode::InvalidNullifier:
      return "invalid-nullifier";
    case core::ErrCode::InvalidProof:
      return "invalid-proof";
    case core::ErrCode::InvalidTier:
      return "invalid-tier";
    case core::ErrCode::InvalidFee:
      return "invalid-fee";
    case core::ErrCode::InvalidPow:
      return "invalid-pow";
    case core::ErrCode::Unsupported:
      return "unsupported";
    case core::ErrCode::CryptoFailure:
      return "crypto-failure";
    case core::ErrCode::EntropyFailure:
      return "entropy-failure";
    case core::ErrCode::IoError:
      return "io-error";
    case core::ErrCode::InsufficientFunds:
      return "insufficient-funds";
    case core::ErrCode::InvalidState:
      return "invalid-state";
    case core::ErrCode::ThresholdNotMet:
      return "threshold-not-met";
    case core::ErrCode::PolicyRejection:
      return "policy-rejection";
  }
  return "unknown";
}

inline void print_error(std::string_view context, const core::Error& error) {
  std::cerr << context << ": " << error_name(error.code);
  if (!error.message.empty()) {
    std::cerr << ": " << error.message;
  }
  std::cerr << '\n';
}

// Base-10 unsigned parsing without exceptions and without pointer arithmetic.
[[nodiscard]] inline std::optional<std::uint64_t> parse_u64(std::string_view text) {
  if (text.empty() || text.front() == '-') {
    return std::nullopt;
  }
  std::istringstream stream{std::string{text}};
  std::uint64_t value = 0;
  stream >> value;
  if (!stream || !stream.eof()) {
    return std::nullopt;
  }
  return value;
}

[[nodiscard]] inline std::optional<std::uint32_t> parse_u32(std::string_view text) {
  const auto value = parse_u64(text);
  if (!value.has_value() || value.value() > 0xFFFF'FFFFULL) {
    return std::nullopt;
  }
  return static_cast<std::uint32_t>(value.value());
}

[[nodiscard]] inline std::optional<std::uint8_t> parse_u8(std::string_view text) {
  const auto value = parse_u64(text);
  if (!value.has_value() || value.value() > 0xFFULL) {
    return std::nullopt;
  }
  return static_cast<std::uint8_t>(value.value());
}

// Comma-separated unsigned list, used for denomination tables.
[[nodiscard]] inline core::Result<std::vector<std::uint64_t>> parse_u64_list(
    std::string_view text) {
  if (text.empty()) {
    return core::Result<std::vector<std::uint64_t>>::err(core::ErrCode::InvalidArgument,
                                                         "empty list");
  }
  std::vector<std::uint64_t> values;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t comma = text.find(',', start);
    const std::string_view part =
        comma == std::string_view::npos ? text.substr(start) : text.substr(start, comma - start);
    const auto value = parse_u64(part);
    if (!value.has_value()) {
      return core::Result<std::vector<std::uint64_t>>::err(core::ErrCode::InvalidArgument,
                                                           "non-numeric list entry");
    }
    values.push_back(value.value());
    if (comma == std::string_view::npos) {
      break;
    }
    start = comma + 1;
  }
  return core::Result<std::vector<std::uint64_t>>::ok(std::move(values));
}

// Hex from an argument, or from one line of standard input when the argument
// is "-".
[[nodiscard]] inline core::Result<core::Bytes> read_hex(std::string_view argument) {
  if (argument != "-") {
    return core::from_hex(argument);
  }
  std::string line;
  if (!std::getline(std::cin, line)) {
    return core::Result<core::Bytes>::err(core::ErrCode::IoError, "cannot read hex input");
  }
  return core::from_hex(line);
}

}  // namespace holocron::app
