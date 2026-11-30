#pragma once
// Dedicated zeroizing storage for secret material (master secret, spending
// key, viewing keys, KEM secrets, note openings). Non-copyable: secrets never
// travel implicitly.

#include <cstddef>
#include <utility>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"

namespace holocron::core {

class SecretBytes {
 public:
  SecretBytes() = default;
  explicit SecretBytes(Bytes bytes) noexcept : bytes_(std::move(bytes)) {}
  ~SecretBytes() { clear(); }

  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;

  SecretBytes(SecretBytes&& other) noexcept : bytes_(std::move(other.bytes_)) {
    other.bytes_.clear();
  }
  SecretBytes& operator=(SecretBytes&& other) noexcept {
    if (this != &other) {
      clear();
      bytes_ = std::move(other.bytes_);
      other.bytes_.clear();
    }
    return *this;
  }

  void clear() noexcept {
    if (!bytes_.empty()) {
      secure_zero(MutByteView{bytes_.data(), bytes_.size()});
      bytes_.clear();
      bytes_.shrink_to_fit();
    }
  }

  [[nodiscard]] ByteView view() const noexcept { return ByteView{bytes_.data(), bytes_.size()}; }
  [[nodiscard]] MutByteView mutable_view() noexcept { return MutByteView{bytes_.data(), bytes_.size()}; }
  [[nodiscard]] std::size_t size() const noexcept { return bytes_.size(); }
  [[nodiscard]] bool empty() const noexcept { return bytes_.empty(); }

 private:
  Bytes bytes_;
};

}  // namespace holocron::core
