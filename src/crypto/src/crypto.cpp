#include "holocron/crypto/crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"

namespace holocron::crypto {
namespace {

using core::Byte;
using core::ByteView;
using core::ErrCode;
using core::FixedBytes;
using core::Result;
using core::SecretBytes;
using core::Status;

struct MdCtxDeleter {
  void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

struct MdDeleter {
  void operator()(EVP_MD* md) const noexcept { EVP_MD_free(md); }
};
using MdPtr = std::unique_ptr<EVP_MD, MdDeleter>;

struct MacDeleter {
  void operator()(EVP_MAC* mac) const noexcept { EVP_MAC_free(mac); }
};
using MacPtr = std::unique_ptr<EVP_MAC, MacDeleter>;

struct MacCtxDeleter {
  void operator()(EVP_MAC_CTX* ctx) const noexcept { EVP_MAC_CTX_free(ctx); }
};
using MacCtxPtr = std::unique_ptr<EVP_MAC_CTX, MacCtxDeleter>;

struct PkeyDeleter {
  void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

struct PkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;

[[nodiscard]] std::vector<unsigned char> u8_copy(ByteView in) {
  std::vector<unsigned char> out(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    out[i] = std::to_integer<unsigned char>(in[i]);
  }
  return out;
}

[[nodiscard]] core::Bytes bytes_from_u8(const std::vector<unsigned char>& in) {
  core::Bytes out(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    out[i] = static_cast<Byte>(in[i]);
  }
  return out;
}

[[nodiscard]] bool digest_tag(EVP_MD_CTX* ctx, core::Tag tag) {
  const std::string_view text = core::tag_text(tag);
  return EVP_DigestUpdate(ctx, text.data(), text.size()) == 1;
}

[[nodiscard]] bool mac_tag(EVP_MAC_CTX* ctx, core::Tag tag) {
  const std::string_view text = core::tag_text(tag);
  const std::vector<unsigned char> copy(text.begin(), text.end());
  return EVP_MAC_update(ctx, copy.data(), copy.size()) == 1;
}

[[nodiscard]] std::optional<FixedBytes<core::kHashBytes>> digest_sha3_512(
    core::Tag tag, std::initializer_list<ByteView> parts) {
  const MdCtxPtr ctx{EVP_MD_CTX_new()};
  if (!ctx) {
    return std::nullopt;
  }
  const MdPtr md{EVP_MD_fetch(nullptr, "SHA3-512", nullptr)};
  if (!md || EVP_DigestInit_ex(ctx.get(), md.get(), nullptr) != 1 || !digest_tag(ctx.get(), tag)) {
    return std::nullopt;
  }
  for (const ByteView part : parts) {
    if (EVP_DigestUpdate(ctx.get(), part.data(), part.size()) != 1) {
      return std::nullopt;
    }
  }
  std::array<unsigned char, core::kHashBytes> buffer{};
  unsigned int length = 0;
  if (EVP_DigestFinal_ex(ctx.get(), buffer.data(), &length) != 1 || length != core::kHashBytes) {
    return std::nullopt;
  }
  FixedBytes<core::kHashBytes> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>(buffer[i]);
  }
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return out;
}

[[nodiscard]] std::optional<core::Bytes> digest_shake256(core::Tag tag,
                                                         std::initializer_list<ByteView> parts,
                                                         std::size_t out_len) {
  if (out_len == 0) {
    return std::nullopt;
  }
  const MdCtxPtr ctx{EVP_MD_CTX_new()};
  if (!ctx) {
    return std::nullopt;
  }
  const MdPtr md{EVP_MD_fetch(nullptr, "SHAKE-256", nullptr)};
  if (!md || EVP_DigestInit_ex(ctx.get(), md.get(), nullptr) != 1 || !digest_tag(ctx.get(), tag)) {
    return std::nullopt;
  }
  for (const ByteView part : parts) {
    if (EVP_DigestUpdate(ctx.get(), part.data(), part.size()) != 1) {
      return std::nullopt;
    }
  }
  std::vector<unsigned char> buffer(out_len);
  if (EVP_DigestFinalXOF(ctx.get(), buffer.data(), out_len) != 1) {
    return std::nullopt;
  }
  core::Bytes out = bytes_from_u8(buffer);
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return out;
}

[[nodiscard]] std::optional<core::Bytes> mac_kmac256(ByteView key, core::Tag tag,
                                                     std::initializer_list<ByteView> parts,
                                                     std::size_t out_len) {
  if (out_len == 0) {
    return std::nullopt;
  }
  const MacPtr mac{EVP_MAC_fetch(nullptr, "KMAC-256", nullptr)};
  if (!mac) {
    return std::nullopt;
  }
  const MacCtxPtr ctx{EVP_MAC_CTX_new(mac.get())};
  if (!ctx) {
    return std::nullopt;
  }
  const std::vector<unsigned char> key_copy = u8_copy(key);
  std::array<OSSL_PARAM, 2> params{};
  params[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_len);
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_MAC_init(ctx.get(), key_copy.data(), key_copy.size(), params.data()) != 1) {
    return std::nullopt;
  }
  if (!mac_tag(ctx.get(), tag)) {
    return std::nullopt;
  }
  for (const ByteView part : parts) {
    const std::vector<unsigned char> copy = u8_copy(part);
    if (!copy.empty() && EVP_MAC_update(ctx.get(), copy.data(), copy.size()) != 1) {
      return std::nullopt;
    }
  }
  std::vector<unsigned char> buffer(out_len);
  std::size_t written = 0;
  if (EVP_MAC_final(ctx.get(), buffer.data(), &written, buffer.size()) != 1 || written != out_len) {
    return std::nullopt;
  }
  core::Bytes out = bytes_from_u8(buffer);
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return out;
}

// Mixes in hardware entropy when the platform exposes a raw entropy device.
// The XOR construction can only add entropy to the CSPRNG output, never remove
// it, which is the HOLO-CR-7 requirement (never weaker than the CSPRNG alone).
void mix_hardware_entropy(std::vector<unsigned char>& buffer) {
  std::ifstream device{"/dev/hwrng", std::ios::binary};
  if (!device) {
    return;
  }
  std::vector<char> hardware(buffer.size());
  device.read(hardware.data(), static_cast<std::streamsize>(hardware.size()));
  const auto read_bytes = device.gcount();
  if (read_bytes <= 0) {
    return;
  }
  const auto total = static_cast<std::size_t>(read_bytes);
  for (std::size_t i = 0; i < total; ++i) {
    buffer[i] = static_cast<unsigned char>(buffer[i] ^ static_cast<unsigned char>(hardware[i]));
  }
  OPENSSL_cleanse(hardware.data(), hardware.size());
}

[[nodiscard]] Result<PkeyPtr> import_mlkem_secret(ByteView secret_key) {
  if (secret_key.size() != core::kMlKemSecretKeyBytes) {
    return Result<PkeyPtr>::err(ErrCode::InvalidSize, "ML-KEM-1024 secret key size");
  }
  std::vector<unsigned char> copy = u8_copy(secret_key);
  PkeyPtr key{
      EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-1024", nullptr, copy.data(), copy.size())};
  OPENSSL_cleanse(copy.data(), copy.size());
  if (!key) {
    return Result<PkeyPtr>::err(ErrCode::CryptoFailure, "ML-KEM-1024 key import");
  }
  return Result<PkeyPtr>::ok(std::move(key));
}

[[nodiscard]] Result<PkeyPtr> import_mlkem_public(ByteView public_key) {
  if (public_key.size() != core::kMlKemPublicKeyBytes) {
    return Result<PkeyPtr>::err(ErrCode::InvalidSize, "ML-KEM-1024 public key size");
  }
  std::vector<unsigned char> copy = u8_copy(public_key);
  PkeyPtr key{
      EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-1024", nullptr, copy.data(), copy.size())};
  if (!key) {
    return Result<PkeyPtr>::err(ErrCode::CryptoFailure, "ML-KEM-1024 public key import");
  }
  return Result<PkeyPtr>::ok(std::move(key));
}

[[nodiscard]] Result<PkeyPtr> import_x448_secret(ByteView secret_key) {
  if (secret_key.size() != core::kX448KeyBytes) {
    return Result<PkeyPtr>::err(ErrCode::InvalidSize, "X448 secret key size");
  }
  std::vector<unsigned char> copy = u8_copy(secret_key);
  PkeyPtr key{EVP_PKEY_new_raw_private_key_ex(nullptr, "X448", nullptr, copy.data(), copy.size())};
  OPENSSL_cleanse(copy.data(), copy.size());
  if (!key) {
    return Result<PkeyPtr>::err(ErrCode::CryptoFailure, "X448 key import");
  }
  return Result<PkeyPtr>::ok(std::move(key));
}

[[nodiscard]] Result<PkeyPtr> import_x448_public(ByteView public_key) {
  if (public_key.size() != core::kX448KeyBytes) {
    return Result<PkeyPtr>::err(ErrCode::InvalidSize, "X448 public key size");
  }
  std::vector<unsigned char> copy = u8_copy(public_key);
  PkeyPtr key{EVP_PKEY_new_raw_public_key_ex(nullptr, "X448", nullptr, copy.data(), copy.size())};
  if (!key) {
    return Result<PkeyPtr>::err(ErrCode::CryptoFailure, "X448 public key import");
  }
  return Result<PkeyPtr>::ok(std::move(key));
}

}  // namespace

FixedBytes<core::kHashBytes> sha3_512(core::Tag tag, ByteView data) {
  const auto out = digest_sha3_512(tag, {data});
  if (!out) {
    throw std::runtime_error("SHA3-512 unavailable");  // programmer/environment error
  }
  return *out;
}

FixedBytes<core::kHashBytes> sha3_512(core::Tag tag, std::initializer_list<ByteView> parts) {
  const auto out = digest_sha3_512(tag, parts);
  if (!out) {
    throw std::runtime_error("SHA3-512 unavailable");
  }
  return *out;
}

core::Bytes shake256(core::Tag tag, ByteView data, std::size_t out_len) {
  const auto out = digest_shake256(tag, {data}, out_len);
  if (!out) {
    throw std::runtime_error("SHAKE256 unavailable");
  }
  return *out;
}

core::Bytes shake256(core::Tag tag, std::initializer_list<ByteView> parts, std::size_t out_len) {
  const auto out = digest_shake256(tag, parts, out_len);
  if (!out) {
    throw std::runtime_error("SHAKE256 unavailable");
  }
  return *out;
}

core::Bytes kmac256(ByteView key, core::Tag tag, ByteView data, std::size_t out_len) {
  const auto out = mac_kmac256(key, tag, {data}, out_len);
  if (!out) {
    throw std::runtime_error("KMAC256 unavailable");
  }
  return *out;
}

core::Bytes kmac256(ByteView key, core::Tag tag, std::initializer_list<ByteView> parts,
                    std::size_t out_len) {
  const auto out = mac_kmac256(key, tag, parts, out_len);
  if (!out) {
    throw std::runtime_error("KMAC256 unavailable");
  }
  return *out;
}

bool verify_kmac256(ByteView key, core::Tag tag, std::initializer_list<ByteView> parts,
                    ByteView expected) {
  const auto computed = mac_kmac256(key, tag, parts, expected.size());
  if (!computed) {
    return false;
  }
  // constant-time
  const bool equal =
      core::bytes_equal(core::ByteView{computed->data(), computed->size()}, expected);
  return equal;
}

core::Status random_bytes(core::MutByteView out) {
  if (out.empty()) {
    return Status::success();
  }
  if (out.size() > static_cast<std::size_t>(INT_MAX)) {
    return Status{ErrCode::InvalidSize, "random request too large"};
  }
  std::vector<unsigned char> buffer(out.size());
  if (RAND_bytes(buffer.data(), static_cast<int>(buffer.size())) != 1) {
    return Status{ErrCode::EntropyFailure, "CSPRNG failure"};
  }
  mix_hardware_entropy(buffer);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>(buffer[i]);
  }
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return Status::success();
}

Result<core::Bytes> chacha20_zero_nonce(ByteView key, ByteView data) {
  if (key.size() != 32) {
    return Result<core::Bytes>::err(ErrCode::InvalidSize, "ChaCha20 key must be 32 bytes");
  }
  using CipherCtxDeleter = void (*)(EVP_CIPHER_CTX*);
  const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> ctx(EVP_CIPHER_CTX_new(),
                                                              EVP_CIPHER_CTX_free);
  if (!ctx) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "ChaCha20 context");
  }
  std::array<unsigned char, 16> iv{};
  iv.fill(0);
  const std::vector<unsigned char> key_copy = u8_copy(key);
  if (EVP_EncryptInit_ex(ctx.get(), EVP_chacha20(), nullptr, key_copy.data(), iv.data()) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "ChaCha20 init");
  }
  const std::vector<unsigned char> input = u8_copy(data);
  std::vector<unsigned char> output(data.size() + 16);
  const std::span<unsigned char> output_view{output};
  int written = 0;
  int total = 0;
  if (!input.empty() && EVP_EncryptUpdate(ctx.get(), output_view.data(), &written, input.data(),
                                          static_cast<int>(input.size())) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "ChaCha20 update");
  }
  total += written;
  if (EVP_EncryptFinal_ex(ctx.get(), output_view.subspan(static_cast<std::size_t>(total)).data(),
                          &written) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "ChaCha20 final");
  }
  total += written;
  output.resize(static_cast<std::size_t>(total));
  core::Bytes out = bytes_from_u8(output);
  OPENSSL_cleanse(output.data(), output.size());
  return Result<core::Bytes>::ok(std::move(out));
}

Result<MlKemKeyPair> MlKem1024::keygen(ByteView seed) {
  if (seed.size() != core::kMlKemSeedBytes) {
    return Result<MlKemKeyPair>::err(ErrCode::InvalidSize, "ML-KEM-1024 seed must be 64 bytes");
  }
  const PkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr)};
  if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 keygen init");
  }
  std::vector<unsigned char> seed_copy = u8_copy(seed);
  std::array<OSSL_PARAM, 2> params{};
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed_copy.data(),
                                                seed_copy.size());
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_PKEY_CTX_set_params(ctx.get(), params.data()) != 1) {
    OPENSSL_cleanse(seed_copy.data(), seed_copy.size());
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 seed");
  }
  EVP_PKEY* raw_key = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw_key) != 1) {
    OPENSSL_cleanse(seed_copy.data(), seed_copy.size());
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 keygen");
  }
  const PkeyPtr key{raw_key};
  OPENSSL_cleanse(seed_copy.data(), seed_copy.size());

  std::size_t public_len = 0;
  if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0,
                                      &public_len) != 1 ||
      public_len != core::kMlKemPublicKeyBytes) {
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 public export");
  }
  std::vector<unsigned char> public_bytes(public_len);
  if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, public_bytes.data(),
                                      public_bytes.size(), &public_len) != 1) {
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 public export");
  }
  std::size_t secret_len = 0;
  if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, nullptr, 0,
                                      &secret_len) != 1 ||
      secret_len != core::kMlKemSecretKeyBytes) {
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 secret export");
  }
  std::vector<unsigned char> secret_bytes(secret_len);
  if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, secret_bytes.data(),
                                      secret_bytes.size(), &secret_len) != 1) {
    return Result<MlKemKeyPair>::err(ErrCode::CryptoFailure, "ML-KEM-1024 secret export");
  }

  MlKemKeyPair pair;
  for (std::size_t i = 0; i < pair.public_key.size(); ++i) {
    pair.public_key[i] = static_cast<Byte>(public_bytes[i]);
  }
  pair.secret_key = SecretBytes{bytes_from_u8(secret_bytes)};
  OPENSSL_cleanse(secret_bytes.data(), secret_bytes.size());
  return Result<MlKemKeyPair>::ok(std::move(pair));
}

Result<FixedBytes<core::kMlKemPublicKeyBytes>> MlKem1024::public_key_from_secret(
    ByteView secret_key) {
  auto imported = import_mlkem_secret(secret_key);
  if (!imported) {
    return Result<FixedBytes<core::kMlKemPublicKeyBytes>>::err(imported.code(),
                                                               imported.error().message);
  }
  std::size_t length = 0;
  if (EVP_PKEY_get_octet_string_param(imported.value().get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0,
                                      &length) != 1 ||
      length != core::kMlKemPublicKeyBytes) {
    return Result<FixedBytes<core::kMlKemPublicKeyBytes>>::err(ErrCode::CryptoFailure,
                                                               "ML-KEM-1024 public export");
  }
  std::vector<unsigned char> buffer(length);
  if (EVP_PKEY_get_octet_string_param(imported.value().get(), OSSL_PKEY_PARAM_PUB_KEY,
                                      buffer.data(), buffer.size(), &length) != 1) {
    return Result<FixedBytes<core::kMlKemPublicKeyBytes>>::err(ErrCode::CryptoFailure,
                                                               "ML-KEM-1024 public export");
  }
  FixedBytes<core::kMlKemPublicKeyBytes> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>(buffer[i]);
  }
  return Result<FixedBytes<core::kMlKemPublicKeyBytes>>::ok(out);
}

Result<KemEncapsulation> MlKem1024::encapsulate(ByteView public_key) const {
  auto imported = import_mlkem_public(public_key);
  if (!imported) {
    return Result<KemEncapsulation>::err(imported.code(), imported.error().message);
  }
  const PkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, imported.value().get(), nullptr)};
  if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) != 1) {
    return Result<KemEncapsulation>::err(ErrCode::CryptoFailure, "ML-KEM-1024 encaps init");
  }
  std::size_t ciphertext_len = 0;
  std::size_t secret_len = 0;
  if (EVP_PKEY_encapsulate(ctx.get(), nullptr, &ciphertext_len, nullptr, &secret_len) != 1 ||
      ciphertext_len != core::kMlKemCiphertextBytes ||
      secret_len != core::kMlKemSharedSecretBytes) {
    return Result<KemEncapsulation>::err(ErrCode::CryptoFailure, "ML-KEM-1024 encaps size");
  }
  std::vector<unsigned char> ciphertext(ciphertext_len);
  std::vector<unsigned char> secret(secret_len);
  if (EVP_PKEY_encapsulate(ctx.get(), ciphertext.data(), &ciphertext_len, secret.data(),
                           &secret_len) != 1) {
    return Result<KemEncapsulation>::err(ErrCode::CryptoFailure, "ML-KEM-1024 encaps");
  }
  KemEncapsulation out{.ciphertext = bytes_from_u8(ciphertext),
                       .shared_secret = SecretBytes{bytes_from_u8(secret)}};
  OPENSSL_cleanse(secret.data(), secret.size());
  return Result<KemEncapsulation>::ok(std::move(out));
}

Result<SecretBytes> MlKem1024::decapsulate(ByteView secret_key, ByteView ciphertext) const {
  auto imported = import_mlkem_secret(secret_key);
  if (!imported) {
    return Result<SecretBytes>::err(imported.code(), imported.error().message);
  }
  if (ciphertext.size() != core::kMlKemCiphertextBytes) {
    return Result<SecretBytes>::err(ErrCode::InvalidSize, "ML-KEM-1024 ciphertext size");
  }
  const PkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, imported.value().get(), nullptr)};
  if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1) {
    return Result<SecretBytes>::err(ErrCode::CryptoFailure, "ML-KEM-1024 decaps init");
  }
  std::vector<unsigned char> input = u8_copy(ciphertext);
  std::vector<unsigned char> secret(core::kMlKemSharedSecretBytes);
  std::size_t secret_len = secret.size();
  if (EVP_PKEY_decapsulate(ctx.get(), secret.data(), &secret_len, input.data(), input.size()) !=
          1 ||
      secret_len != core::kMlKemSharedSecretBytes) {
    return Result<SecretBytes>::err(ErrCode::CryptoFailure, "ML-KEM-1024 decaps");
  }
  SecretBytes out{bytes_from_u8(secret)};
  OPENSSL_cleanse(secret.data(), secret.size());
  return Result<SecretBytes>::ok(std::move(out));
}

Result<X448KeyPair> X448::keygen(ByteView seed) {
  if (seed.size() != core::kX448KeyBytes) {
    return Result<X448KeyPair>::err(ErrCode::InvalidSize, "X448 seed must be 56 bytes");
  }
  auto imported = import_x448_secret(seed);
  if (!imported) {
    return Result<X448KeyPair>::err(imported.code(), imported.error().message);
  }
  std::vector<unsigned char> public_key(core::kX448KeyBytes);
  std::size_t public_len = public_key.size();
  if (EVP_PKEY_get_raw_public_key(imported.value().get(), public_key.data(), &public_len) != 1 ||
      public_len != core::kX448KeyBytes) {
    return Result<X448KeyPair>::err(ErrCode::CryptoFailure, "X448 public export");
  }
  X448KeyPair pair;
  for (std::size_t i = 0; i < pair.public_key.size(); ++i) {
    pair.public_key[i] = static_cast<Byte>(public_key[i]);
  }
  pair.secret_key = SecretBytes{core::copy_bytes(seed)};
  return Result<X448KeyPair>::ok(std::move(pair));
}

Result<FixedBytes<core::kX448KeyBytes>> X448::public_key_from_secret(ByteView secret_key) {
  auto imported = import_x448_secret(secret_key);
  if (!imported) {
    return Result<FixedBytes<core::kX448KeyBytes>>::err(imported.code(), imported.error().message);
  }
  std::vector<unsigned char> buffer(core::kX448KeyBytes);
  std::size_t length = buffer.size();
  if (EVP_PKEY_get_raw_public_key(imported.value().get(), buffer.data(), &length) != 1 ||
      length != core::kX448KeyBytes) {
    return Result<FixedBytes<core::kX448KeyBytes>>::err(ErrCode::CryptoFailure,
                                                        "X448 public export");
  }
  FixedBytes<core::kX448KeyBytes> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>(buffer[i]);
  }
  return Result<FixedBytes<core::kX448KeyBytes>>::ok(out);
}

Result<SecretBytes> X448::diffie_hellman(ByteView secret_key, ByteView peer_public_key) {
  auto secret = import_x448_secret(secret_key);
  if (!secret) {
    return Result<SecretBytes>::err(secret.code(), secret.error().message);
  }
  auto peer = import_x448_public(peer_public_key);
  if (!peer) {
    return Result<SecretBytes>::err(peer.code(), peer.error().message);
  }
  const PkeyCtxPtr ctx{EVP_PKEY_CTX_new(secret.value().get(), nullptr)};
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
      EVP_PKEY_derive_set_peer(ctx.get(), peer.value().get()) != 1) {
    return Result<SecretBytes>::err(ErrCode::CryptoFailure, "X448 derive init");
  }
  std::size_t length = 0;
  if (EVP_PKEY_derive(ctx.get(), nullptr, &length) != 1 || length != core::kX448SharedSecretBytes) {
    return Result<SecretBytes>::err(ErrCode::CryptoFailure, "X448 derive size");
  }
  std::vector<unsigned char> buffer(length);
  if (EVP_PKEY_derive(ctx.get(), buffer.data(), &length) != 1) {
    return Result<SecretBytes>::err(ErrCode::CryptoFailure, "X448 derive");
  }
  SecretBytes out{bytes_from_u8(buffer)};
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return Result<SecretBytes>::ok(std::move(out));
}

Result<KemEncapsulation> X448::encapsulate(ByteView public_key) const {
  std::array<Byte, core::kX448KeyBytes> seed{};
  const core::Status status = random_bytes(core::MutByteView{seed.data(), seed.size()});
  if (!status) {
    return Result<KemEncapsulation>::err(status.code(), status.error().message);
  }
  auto ephemeral = keygen(core::ByteView{seed.data(), seed.size()});
  core::secure_zero(core::MutByteView{seed.data(), seed.size()});
  if (!ephemeral) {
    return Result<KemEncapsulation>::err(ephemeral.code(), ephemeral.error().message);
  }
  auto shared = diffie_hellman(ephemeral.value().secret_key.view(), public_key);
  if (!shared) {
    return Result<KemEncapsulation>::err(shared.code(), shared.error().message);
  }
  KemEncapsulation out{.ciphertext = core::copy_bytes(core::view_of(ephemeral.value().public_key)),
                       .shared_secret = std::move(shared).value()};
  return Result<KemEncapsulation>::ok(std::move(out));
}

Result<SecretBytes> X448::decapsulate(ByteView secret_key, ByteView ciphertext) const {
  return diffie_hellman(secret_key, ciphertext);
}

Result<SlhDsaKeyPair> slh_dsa_keygen() {
  const std::string parameter_set{kSlhDsaParameterSet};
  const PkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_name(nullptr, parameter_set.c_str(), nullptr)};
  if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
    return Result<SlhDsaKeyPair>::err(ErrCode::CryptoFailure, "SLH-DSA keygen init");
  }
  EVP_PKEY* raw_key = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw_key) != 1) {
    return Result<SlhDsaKeyPair>::err(ErrCode::CryptoFailure, "SLH-DSA keygen");
  }
  const PkeyPtr key{raw_key};
  if (!key) {
    return Result<SlhDsaKeyPair>::err(ErrCode::CryptoFailure, "SLH-DSA keygen");
  }
  std::size_t public_len = 0;
  std::size_t secret_len = 0;
  EVP_PKEY_get_raw_public_key(key.get(), nullptr, &public_len);
  EVP_PKEY_get_raw_private_key(key.get(), nullptr, &secret_len);
  if (public_len == 0 || secret_len == 0) {
    return Result<SlhDsaKeyPair>::err(ErrCode::CryptoFailure, "SLH-DSA key export size");
  }
  std::vector<unsigned char> public_key(public_len);
  std::vector<unsigned char> secret_key(secret_len);
  if (EVP_PKEY_get_raw_public_key(key.get(), public_key.data(), &public_len) != 1 ||
      EVP_PKEY_get_raw_private_key(key.get(), secret_key.data(), &secret_len) != 1) {
    return Result<SlhDsaKeyPair>::err(ErrCode::CryptoFailure, "SLH-DSA key export");
  }
  SlhDsaKeyPair pair{.public_key = bytes_from_u8(public_key),
                     .secret_key = SecretBytes{bytes_from_u8(secret_key)}};
  OPENSSL_cleanse(secret_key.data(), secret_key.size());
  return Result<SlhDsaKeyPair>::ok(std::move(pair));
}

Result<core::Bytes> slh_dsa_sign(ByteView secret_key, ByteView message) {
  if (secret_key.empty() || message.empty()) {
    return Result<core::Bytes>::err(ErrCode::InvalidArgument, "empty SLH-DSA input");
  }
  std::vector<unsigned char> secret_copy = u8_copy(secret_key);
  const PkeyPtr key{
      EVP_PKEY_new_raw_private_key_ex(nullptr, std::string(kSlhDsaParameterSet).c_str(), nullptr,
                                      secret_copy.data(), secret_copy.size())};
  OPENSSL_cleanse(secret_copy.data(), secret_copy.size());
  if (!key) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "SLH-DSA key import");
  }
  const MdCtxPtr ctx{EVP_MD_CTX_new()};
  if (!ctx || EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(),
                                    nullptr) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "SLH-DSA sign init");
  }
  std::vector<unsigned char> message_copy = u8_copy(message);
  std::size_t signature_len = 0;
  if (EVP_DigestSign(ctx.get(), nullptr, &signature_len, message_copy.data(),
                     message_copy.size()) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "SLH-DSA sign size");
  }
  std::vector<unsigned char> signature(signature_len);
  if (EVP_DigestSign(ctx.get(), signature.data(), &signature_len, message_copy.data(),
                     message_copy.size()) != 1) {
    return Result<core::Bytes>::err(ErrCode::CryptoFailure, "SLH-DSA sign");
  }
  return Result<core::Bytes>::ok(bytes_from_u8(signature));
}

core::Status slh_dsa_verify(ByteView public_key, ByteView message, ByteView signature) {
  std::vector<unsigned char> public_copy = u8_copy(public_key);
  const PkeyPtr key{
      EVP_PKEY_new_raw_public_key_ex(nullptr, std::string(kSlhDsaParameterSet).c_str(), nullptr,
                                     public_copy.data(), public_copy.size())};
  if (!key) {
    return Status{ErrCode::CryptoFailure, "SLH-DSA public key import"};
  }
  const MdCtxPtr ctx{EVP_MD_CTX_new()};
  if (!ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(),
                                      nullptr) != 1) {
    return Status{ErrCode::CryptoFailure, "SLH-DSA verify init"};
  }
  std::vector<unsigned char> message_copy = u8_copy(message);
  std::vector<unsigned char> signature_copy = u8_copy(signature);
  if (EVP_DigestVerify(ctx.get(), signature_copy.data(), signature_copy.size(), message_copy.data(),
                       message_copy.size()) != 1) {
    return Status{ErrCode::InvalidProof, "SLH-DSA signature rejected"};
  }
  return Status::success();
}

}  // namespace holocron::crypto
