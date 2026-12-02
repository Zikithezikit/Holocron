#pragma once
// Errors and a small result type. Expected failures (bad input, invalid proof)
// travel as values; exceptions stay reserved for programmer and allocation
// errors (see CLAUDE.md).

#include <string_view>
#include <utility>
#include <variant>

namespace holocron::core {

enum class ErrCode : unsigned char {
  Ok = 0,
  InvalidSize,
  InvalidEncoding,
  InvalidVersion,
  InvalidArgument,
  OutOfRange,
  NotFound,
  Duplicate,
  Expired,
  AlreadySpent,
  InvalidAnchor,
  InvalidNullifier,
  InvalidProof,
  InvalidTier,
  InvalidFee,
  InvalidPow,
  Unsupported,
  CryptoFailure,
  EntropyFailure,
  IoError,
  InsufficientFunds,
  InvalidState,
  ThresholdNotMet,
  PolicyRejection,
};

struct Error {
  ErrCode code{ErrCode::Ok};
  std::string_view message;
};

// Result<T> holds either a value or an Error. It is [[nodiscard]]: ignoring a
// possible failure is a bug.
template <class T>
class [[nodiscard]] Result {
 public:
  static Result ok(T value) { return Result{std::move(value)}; }
  static Result err(ErrCode code, std::string_view message = {}) {
    return Result{Error{.code = code, .message = message}};
  }

  [[nodiscard]] bool ok() const noexcept { return std::holds_alternative<T>(value_); }
  explicit operator bool() const noexcept { return ok(); }

  [[nodiscard]] T& value() & { return std::get<T>(value_); }
  [[nodiscard]] const T& value() const& { return std::get<T>(value_); }
  [[nodiscard]] T&& value() && { return std::get<T>(std::move(value_)); }
  [[nodiscard]] const Error& error() const& { return std::get<Error>(value_); }
  [[nodiscard]] ErrCode code() const { return ok() ? ErrCode::Ok : error().code; }

 private:
  explicit Result(T value) : value_(std::in_place_index<0>, std::move(value)) {}
  explicit Result(Error error) : value_(std::in_place_index<1>, error) {}

  std::variant<T, Error> value_;
};

// Status is Result<void>: success or an Error.
class [[nodiscard]] Status {
 public:
  Status() noexcept = default;
  explicit Status(ErrCode code, std::string_view message = {})
      : error_{.code = code, .message = message} {}
  static Status success() noexcept { return Status{}; }

  [[nodiscard]] bool ok() const noexcept { return error_.code == ErrCode::Ok; }
  explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }
  [[nodiscard]] ErrCode code() const noexcept { return error_.code; }

 private:
  Error error_{};
};

inline Status fail(ErrCode code, std::string_view message = {}) { return Status{code, message}; }

}  // namespace holocron::core
