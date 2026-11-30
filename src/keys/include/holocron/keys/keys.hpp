#pragma once
// Spec: Keys and addresses (HOLO-KA-*).
//
// One 64-byte master secret roots the whole wallet key hierarchy. Spending
// authority (sk, ak, nk) and the delivery branch (dk_seed) are separate so a
// viewing key never grants spending power.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::keys {

inline constexpr std::uint16_t kAddressRecordVersion = 1;
inline constexpr std::size_t kDiversifierBytes = 4;

// Fixed address-record offsets. The record is assembled field by field and the
// total is asserted against the spec's 1,049,081 bytes.
inline constexpr std::size_t kRecordVersionOffset = 0;              // 2
inline constexpr std::size_t kRecordValidUntilOffset = 2;           // 8
inline constexpr std::size_t kRecordOwnerTagOffset = 10;            // 64
inline constexpr std::size_t kRecordMlKemOffset = 74;               // 1,568
inline constexpr std::size_t kRecordMcelieceOffset = 1'642;         // 1,047,319
inline constexpr std::size_t kRecordX448Offset = 1'048'961;         // 56
inline constexpr std::size_t kRecordProviderOffset = 1'049'017;     // 32
inline constexpr std::size_t kRecordInboxOffset = 1'049'049;        // 32

static_assert(kRecordInboxOffset + core::kInboxTokenBytes == core::kAddressRecordBytes);
static_assert(core::kAddressRecordBytes == 1'049'081);

// The wallet's root secret. Constructed from 64 OS CSPRNG bytes mixed through
// SHAKE256 with a wallet-held seed (HOLO-KA-1).
struct MasterSecret {
  core::SecretBytes bytes;  // 64 bytes
};

// Spending and nullifier keys (HOLO-KA-2). dk_seed is the Threshold-design
// delivery seed; the ratcheted Objective design keeps it per epoch instead.
struct KeyHierarchy {
  core::SecretBytes sk;
  core::SecretBytes ak;
  core::SecretBytes nk;
  core::SecretBytes dk_seed;
};

// HOLO-KA-1. `wallet_seed` may be empty; it is absorbed into SHAKE256 and
// XORed with fresh CSPRNG output, so the result is never weaker than the
// CSPRNG.
[[nodiscard]] core::Result<MasterSecret> create_master_secret(core::ByteView wallet_seed);

// HOLO-KA-2. sk = KMAC(ms, sk); ak = KMAC(sk, ak); nk = KMAC(sk, nk);
// dk_seed = KMAC(ms, dk).
[[nodiscard]] core::Result<KeyHierarchy> derive_keys(core::ByteView ms);

// owner_tag_d = H512(tag("owner") || ak || d), d as 4 little-endian bytes.
[[nodiscard]] core::Result<core::FixedBytes<core::kOwnerTagBytes>> owner_tag(
    core::ByteView ak, std::uint32_t diversifier);

// Delivery seeds derived from dk_seed, each from its own KMAC invocation with
// its own tag (HOLO-KA-7).
struct DeliverySeeds {
  core::SecretBytes mlkem_seed;     // 64: FIPS 203 d || z
  core::SecretBytes mceliece_seed;  // 32
  core::SecretBytes x448_seed;      // 56
  core::FixedBytes<core::kInboxTokenBytes> inbox_token{};
};

[[nodiscard]] core::Result<DeliverySeeds> derive_delivery_seeds(core::ByteView dk_seed,
                                                                std::uint32_t diversifier);

// Key pairs a diversified address needs. The McEliece public key is supplied
// by the caller because no vetted McEliece backend is linked (see
// IMPLEMENTATION.md); every other field is derived.
struct MlKemAddressKeys {
  core::FixedBytes<core::kMlKemPublicKeyBytes> public_key{};
  core::SecretBytes secret_key;
};

struct X448AddressKeys {
  core::FixedBytes<core::kX448KeyBytes> public_key{};
  core::SecretBytes secret_key;
};

struct AddressKeys {
  std::uint32_t diversifier{0};
  core::SecretBytes mlkem_seed;
  core::SecretBytes mceliece_seed;
  core::SecretBytes x448_seed;
  MlKemAddressKeys mlkem;
  X448AddressKeys x448;
  core::FixedBytes<core::kInboxTokenBytes> inbox_token{};
};

// Derives the ML-KEM-1024 and X448 key pairs and the inbox token for one
// diversifier. The McEliece seed is returned; producing its key pair requires
// the optional backend.
[[nodiscard]] core::Result<AddressKeys> derive_address_keys(core::ByteView dk_seed,
                                                            std::uint32_t diversifier);

// An address record. Every field has a fixed length; encode() writes exactly
// kAddressRecordBytes.
struct AddressRecord {
  std::uint16_t version{kAddressRecordVersion};
  std::uint64_t valid_until{0};
  core::FixedBytes<core::kOwnerTagBytes> owner_tag{};
  core::FixedBytes<core::kMlKemPublicKeyBytes> mlkem_public{};
  core::Bytes mceliece_public;  // exactly kMceliecePublicKeyBytes
  core::FixedBytes<core::kX448KeyBytes> x448_public{};
  core::FixedBytes<core::kProviderIdBytes> provider_id{};
  core::FixedBytes<core::kInboxTokenBytes> inbox_token{};

  [[nodiscard]] core::Bytes encode() const;
  [[nodiscard]] static core::Result<AddressRecord> decode(core::ByteView bytes);
};

// A short address: H512(tag("addr") || record) || route.
struct Address {
  core::FixedBytes<core::kHashBytes> record_hash{};
  core::FixedBytes<core::kProviderIdBytes> provider_id{};
  core::FixedBytes<core::kInboxTokenBytes> inbox_token{};

  [[nodiscard]] core::FixedBytes<core::kAddressBytes> encode() const;
  [[nodiscard]] static core::Result<Address> decode(core::ByteView bytes);
};

// Assembles a record from derived keys and a caller-supplied McEliece public
// key, then derives the short address. HOLO-KA-3, HOLO-KA-4, HOLO-KA-7.
[[nodiscard]] core::Result<AddressRecord> make_address_record(
    const AddressKeys& keys, core::ByteView ak, std::uint32_t diversifier,
    std::uint64_t valid_until, core::ByteView provider_id,
    core::ByteView mceliece_public);

[[nodiscard]] core::FixedBytes<core::kHashBytes> record_hash(const AddressRecord& record);

[[nodiscard]] core::Result<Address> address_of(const AddressRecord& record);

// HOLO-KA-4: the sender recomputes H512(tag("addr") || record) and checks the
// route against the address before using any key.
[[nodiscard]] core::Status verify_address_record(const AddressRecord& record,
                                                 const Address& address);

// HOLO-KA-8. A sender must not start a payment whose release window ends after
// the record expires.
[[nodiscard]] bool may_pay_to(const AddressRecord& record, std::uint64_t current_height,
                              std::uint64_t release_window_blocks) noexcept;

// Viewing keys. The incoming key reads notes; the full key also computes
// nullifiers. They carry no spending key.
struct IncomingViewingKey {
  core::SecretBytes dk_seed;
  core::SecretBytes ak;
};

struct FullViewingKey {
  core::SecretBytes dk_seed;
  core::SecretBytes ak;
  core::SecretBytes nk;
};

// HOLO-KA-9 objective: dk_(e+1) = KMAC(dk_e, tag("ratchet"), 64).
[[nodiscard]] core::Result<core::SecretBytes> ratchet_delivery_seed(core::ByteView dk_seed,
                                                                    std::uint64_t epochs);

}  // namespace holocron::keys
