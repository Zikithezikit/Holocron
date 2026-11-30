#pragma once
// Spec: Cryptographic suite (HOLO-CR-*). Hashing, XOF, KMAC, AEAD, entropy,
// KEM and signature wrappers over OpenSSL 3.5 primitives. No primitive is
// implemented here; this file only fixes the suite and the domain separation.

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string_view>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/core/tags.hpp"

namespace holocron::crypto {

// HOLO-CR-1: all ledger hashing is SHA3-512 (fixed 512-bit output).
[[nodiscard]] core::FixedBytes<core::kHashBytes> sha3_512(core::Tag tag, core::ByteView data);
[[nodiscard]] core::FixedBytes<core::kHashBytes> sha3_512(
    core::Tag tag, std::initializer_list<core::ByteView> parts);

// HOLO-CR-1: XOF is SHAKE256. Output length is at least 32 bytes; callers fix
// exact lengths from the spec.
[[nodiscard]] core::Bytes shake256(core::Tag tag, core::ByteView data, std::size_t out_len);
[[nodiscard]] core::Bytes shake256(core::Tag tag, std::initializer_list<core::ByteView> parts,
                                   std::size_t out_len);

// HOLO-CR-2: every keyed derivation and MAC is KMAC256.
[[nodiscard]] core::Bytes kmac256(core::ByteView key, core::Tag tag, core::ByteView data,
                                  std::size_t out_len);
[[nodiscard]] core::Bytes kmac256(core::ByteView key, core::Tag tag,
                                  std::initializer_list<core::ByteView> parts, std::size_t out_len);

// Constant-time tag comparison for MAC checks.
// constant-time
[[nodiscard]] bool verify_kmac256(core::ByteView key, core::Tag tag,
                                  std::initializer_list<core::ByteView> parts,
                                  core::ByteView expected);

// HOLO-CR-7: CSPRNG output, XORed with conditioned hardware entropy when the
// platform exposes it, so it is never weaker than the CSPRNG alone.
[[nodiscard]] core::Status random_bytes(core::MutByteView out);

// ChaCha20 under the Datacron key, zero nonce (applied one message per key).
[[nodiscard]] core::Result<core::Bytes> chacha20_zero_nonce(core::ByteView key, core::ByteView data);

// Generic KEM interface. The Kaiburr combiner consumes three independent
// implementations; the MacEliece leg is a separate backend so the combiner and
// its tests do not depend on the code-based library being present.
struct KemEncapsulation {
  core::Bytes ciphertext;
  core::SecretBytes shared_secret;
};

class Kem {
 public:
  virtual ~Kem() = default;
  Kem(const Kem&) = delete;
  Kem& operator=(const Kem&) = delete;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual std::size_t public_key_bytes() const noexcept = 0;
  [[nodiscard]] virtual std::size_t ciphertext_bytes() const noexcept = 0;
  [[nodiscard]] virtual core::Result<KemEncapsulation> encapsulate(core::ByteView public_key) const = 0;
  [[nodiscard]] virtual core::Result<core::SecretBytes> decapsulate(
      core::ByteView secret_key, core::ByteView ciphertext) const = 0;

 protected:
  Kem() = default;
};

struct MlKemKeyPair {
  core::FixedBytes<core::kMlKemPublicKeyBytes> public_key{};
  core::SecretBytes secret_key;
};

// FIPS 203, ML-KEM-1024, deterministic key generation from the 64-byte seed
// (d || z) derived by the key hierarchy.
class MlKem1024 final : public Kem {
 public:
  [[nodiscard]] static core::Result<MlKemKeyPair> keygen(core::ByteView seed);
  [[nodiscard]] static core::Result<core::FixedBytes<core::kMlKemPublicKeyBytes>> public_key_from_secret(
      core::ByteView secret_key);

  [[nodiscard]] std::string_view name() const noexcept override { return "ML-KEM-1024"; }
  [[nodiscard]] std::size_t public_key_bytes() const noexcept override {
    return core::kMlKemPublicKeyBytes;
  }
  [[nodiscard]] std::size_t ciphertext_bytes() const noexcept override {
    return core::kMlKemCiphertextBytes;
  }
  [[nodiscard]] core::Result<KemEncapsulation> encapsulate(core::ByteView public_key) const override;
  [[nodiscard]] core::Result<core::SecretBytes> decapsulate(core::ByteView secret_key,
                                                            core::ByteView ciphertext) const override;
};

struct X448KeyPair {
  core::FixedBytes<core::kX448KeyBytes> public_key{};
  core::SecretBytes secret_key;
};

class X448 final : public Kem {
 public:
  [[nodiscard]] static core::Result<X448KeyPair> keygen(core::ByteView seed);
  [[nodiscard]] static core::Result<core::FixedBytes<core::kX448KeyBytes>> public_key_from_secret(
      core::ByteView secret_key);
  // Raw X448 Diffie-Hellman; used by the KEM leg.
  [[nodiscard]] static core::Result<core::SecretBytes> diffie_hellman(core::ByteView secret_key,
                                                                    core::ByteView peer_public_key);

  [[nodiscard]] std::string_view name() const noexcept override { return "X448"; }
  [[nodiscard]] std::size_t public_key_bytes() const noexcept override { return core::kX448KeyBytes; }
  [[nodiscard]] std::size_t ciphertext_bytes() const noexcept override { return core::kX448KeyBytes; }
  [[nodiscard]] core::Result<KemEncapsulation> encapsulate(core::ByteView public_key) const override;
  [[nodiscard]] core::Result<core::SecretBytes> decapsulate(core::ByteView secret_key,
                                                            core::ByteView ciphertext) const override;
};

// FIPS 205 SLH-DSA. Release and directory signatures use the SHAKE-128s
// parameter set; the parameter set is a per-version constant.
inline constexpr std::string_view kSlhDsaParameterSet = "SLH-DSA-SHAKE-128s";

struct SlhDsaKeyPair {
  core::Bytes public_key;
  core::SecretBytes secret_key;
};

[[nodiscard]] core::Result<SlhDsaKeyPair> slh_dsa_keygen();
[[nodiscard]] core::Result<core::Bytes> slh_dsa_sign(core::ByteView secret_key,
                                                     core::ByteView message);
[[nodiscard]] core::Status slh_dsa_verify(core::ByteView public_key, core::ByteView message,
                                          core::ByteView signature);

}  // namespace holocron::crypto
