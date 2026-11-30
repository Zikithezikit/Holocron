#include "holocron/keys/keys.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::keys {
namespace {

using core::Byte;
using core::ByteView;
using core::Bytes;
using core::ErrCode;
using core::FixedBytes;
using core::Result;
using core::Status;

[[nodiscard]] FixedBytes<kDiversifierBytes> encode_diversifier(std::uint32_t d) noexcept {
  FixedBytes<kDiversifierBytes> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>((d >> (8 * i)) & 0xFFU);
  }
  return out;
}

[[nodiscard]] Result<FixedBytes<core::kKeyBytes>> derive_key(ByteView key, core::Tag tag) {
  const Bytes out = crypto::kmac256(key, tag, ByteView{}, core::kKeyBytes);
  if (out.size() != core::kKeyBytes) {
    return Result<FixedBytes<core::kKeyBytes>>::err(ErrCode::CryptoFailure, "KMAC length");
  }
  return core::fixed_from<core::kKeyBytes>(ByteView{out.data(), out.size()});
}

}  // namespace

Result<MasterSecret> create_master_secret(ByteView wallet_seed) {
  // HOLO-KA-1: 64 OS CSPRNG bytes mixed through SHAKE256 with the wallet seed.
  Bytes mixed = crypto::shake256(core::Tag::Ms, wallet_seed, core::kMasterSecretBytes);
  if (mixed.size() != core::kMasterSecretBytes) {
    return Result<MasterSecret>::err(ErrCode::CryptoFailure, "SHAKE256 length");
  }
  std::array<Byte, core::kMasterSecretBytes> fresh{};
  const Status status =
      crypto::random_bytes(core::MutByteView{fresh.data(), fresh.size()});
  if (!status) {
    core::secure_zero(core::MutByteView{mixed.data(), mixed.size()});
    return Result<MasterSecret>::err(status.code(), "entropy");
  }
  for (std::size_t i = 0; i < mixed.size(); ++i) {
    mixed[i] = static_cast<Byte>(static_cast<unsigned char>(mixed[i]) ^
                                 static_cast<unsigned char>(fresh[i]));
  }
  core::secure_zero(core::MutByteView{fresh.data(), fresh.size()});
  return Result<MasterSecret>::ok(MasterSecret{core::SecretBytes{std::move(mixed)}});
}

Result<KeyHierarchy> derive_keys(ByteView ms) {
  if (ms.size() != core::kMasterSecretBytes) {
    return Result<KeyHierarchy>::err(ErrCode::InvalidSize, "master secret must be 64 bytes");
  }
  // HOLO-KA-2.
  auto sk = derive_key(ms, core::Tag::Sk);
  if (!sk) {
    return Result<KeyHierarchy>::err(sk.code(), "sk derivation");
  }
  auto ak = derive_key(core::view_of(sk.value()), core::Tag::Ak);
  if (!ak) {
    return Result<KeyHierarchy>::err(ak.code(), "ak derivation");
  }
  auto nk = derive_key(core::view_of(sk.value()), core::Tag::Nk);
  if (!nk) {
    return Result<KeyHierarchy>::err(nk.code(), "nk derivation");
  }
  auto dk = derive_key(ms, core::Tag::Dk);
  if (!dk) {
    return Result<KeyHierarchy>::err(dk.code(), "dk derivation");
  }

  KeyHierarchy keys;
  keys.sk = core::SecretBytes{Bytes(core::view_of(sk.value()).begin(),
                                    core::view_of(sk.value()).end())};
  keys.ak = core::SecretBytes{Bytes(core::view_of(ak.value()).begin(),
                                    core::view_of(ak.value()).end())};
  keys.nk = core::SecretBytes{Bytes(core::view_of(nk.value()).begin(),
                                    core::view_of(nk.value()).end())};
  keys.dk_seed = core::SecretBytes{Bytes(core::view_of(dk.value()).begin(),
                                         core::view_of(dk.value()).end())};
  return Result<KeyHierarchy>::ok(std::move(keys));
}

Result<FixedBytes<core::kOwnerTagBytes>> owner_tag(ByteView ak, std::uint32_t diversifier) {
  if (ak.size() != core::kKeyBytes) {
    return Result<FixedBytes<core::kOwnerTagBytes>>::err(ErrCode::InvalidSize,
                                                         "ak must be 64 bytes");
  }
  const auto d = encode_diversifier(diversifier);
  return Result<FixedBytes<core::kOwnerTagBytes>>::ok(
      crypto::sha3_512(core::Tag::Owner, {ak, core::view_of(d)}));
}

Result<DeliverySeeds> derive_delivery_seeds(ByteView dk_seed, std::uint32_t diversifier) {
  if (dk_seed.size() != core::kKeyBytes) {
    return Result<DeliverySeeds>::err(ErrCode::InvalidSize, "dk_seed must be 64 bytes");
  }
  const auto d = encode_diversifier(diversifier);

  // HOLO-KA-7: independent KMAC invocation per KEM, each with its own tag and
  // the diversifier as the message. No seed is derived from another seed.
  const Bytes mlkem_seed = crypto::kmac256(dk_seed, core::Tag::KemMlKem, core::view_of(d),
                                           core::kMlKemSeedBytes);
  const Bytes mce_seed =
      crypto::kmac256(dk_seed, core::Tag::KemMce, core::view_of(d), core::kMcelieceSeedBytes);
  const Bytes x448_seed =
      crypto::kmac256(dk_seed, core::Tag::KemX448, core::view_of(d), core::kX448KeyBytes);
  const Bytes inbox =
      crypto::kmac256(dk_seed, core::Tag::Inbox, core::view_of(d), core::kInboxTokenBytes);

  DeliverySeeds seeds;
  seeds.mlkem_seed = core::SecretBytes{mlkem_seed};
  seeds.mceliece_seed = core::SecretBytes{mce_seed};
  seeds.x448_seed = core::SecretBytes{x448_seed};
  auto token = core::fixed_from<core::kInboxTokenBytes>(ByteView{inbox.data(), inbox.size()});
  if (!token) {
    return Result<DeliverySeeds>::err(token.code(), "inbox token");
  }
  seeds.inbox_token = token.value();
  return Result<DeliverySeeds>::ok(std::move(seeds));
}

Result<AddressKeys> derive_address_keys(ByteView dk_seed, std::uint32_t diversifier) {
  auto seeds = derive_delivery_seeds(dk_seed, diversifier);
  if (!seeds) {
    return Result<AddressKeys>::err(seeds.code(), "delivery seeds");
  }
  auto& s = seeds.value();

  auto mlkem = crypto::MlKem1024::keygen(s.mlkem_seed.view());
  if (!mlkem) {
    return Result<AddressKeys>::err(mlkem.code(), "ML-KEM key generation");
  }
  auto x448 = crypto::X448::keygen(s.x448_seed.view());
  if (!x448) {
    return Result<AddressKeys>::err(x448.code(), "X448 key generation");
  }

  AddressKeys keys;
  keys.diversifier = diversifier;
  keys.mlkem_seed = std::move(s.mlkem_seed);
  keys.mceliece_seed = std::move(s.mceliece_seed);
  keys.x448_seed = std::move(s.x448_seed);
  keys.mlkem.public_key = mlkem.value().public_key;
  keys.mlkem.secret_key = std::move(mlkem.value().secret_key);
  keys.x448.public_key = x448.value().public_key;
  keys.x448.secret_key = std::move(x448.value().secret_key);
  keys.inbox_token = s.inbox_token;
  return Result<AddressKeys>::ok(std::move(keys));
}

Bytes AddressRecord::encode() const {
  core::Writer writer;
  writer.u16(version);
  writer.u64(valid_until);
  writer.bytes(core::view_of(owner_tag));
  writer.bytes(core::view_of(mlkem_public));
  writer.bytes(ByteView{mceliece_public.data(), mceliece_public.size()});
  writer.bytes(core::view_of(x448_public));
  writer.bytes(core::view_of(provider_id));
  writer.bytes(core::view_of(inbox_token));
  return writer.take();
}

Result<AddressRecord> AddressRecord::decode(ByteView bytes) {
  if (bytes.size() != core::kAddressRecordBytes) {
    return Result<AddressRecord>::err(ErrCode::InvalidSize, "address record length");
  }
  core::Reader reader{bytes};
  AddressRecord record;
  auto version = reader.u16();
  if (!version) {
    return Result<AddressRecord>::err(version.code(), "record version");
  }
  if (version.value() != kAddressRecordVersion) {
    return Result<AddressRecord>::err(ErrCode::InvalidVersion, "address record version");
  }
  record.version = version.value();
  auto valid_until = reader.u64();
  if (!valid_until) {
    return Result<AddressRecord>::err(valid_until.code(), "valid until");
  }
  record.valid_until = valid_until.value();

  auto owner = reader.take(core::kOwnerTagBytes);
  if (!owner) {
    return Result<AddressRecord>::err(owner.code(), "owner tag");
  }
  record.owner_tag = core::fixed_from_unchecked<core::kOwnerTagBytes>(owner.value());

  auto mlkem = reader.take(core::kMlKemPublicKeyBytes);
  if (!mlkem) {
    return Result<AddressRecord>::err(mlkem.code(), "ML-KEM key");
  }
  record.mlkem_public = core::fixed_from_unchecked<core::kMlKemPublicKeyBytes>(mlkem.value());

  auto mce = reader.take(core::kMceliecePublicKeyBytes);
  if (!mce) {
    return Result<AddressRecord>::err(mce.code(), "McEliece key");
  }
  record.mceliece_public = core::copy_bytes(mce.value());

  auto x448 = reader.take(core::kX448KeyBytes);
  if (!x448) {
    return Result<AddressRecord>::err(x448.code(), "X448 key");
  }
  record.x448_public = core::fixed_from_unchecked<core::kX448KeyBytes>(x448.value());

  auto provider = reader.take(core::kProviderIdBytes);
  if (!provider) {
    return Result<AddressRecord>::err(provider.code(), "provider id");
  }
  record.provider_id = core::fixed_from_unchecked<core::kProviderIdBytes>(provider.value());

  auto inbox = reader.take(core::kInboxTokenBytes);
  if (!inbox) {
    return Result<AddressRecord>::err(inbox.code(), "inbox token");
  }
  record.inbox_token = core::fixed_from_unchecked<core::kInboxTokenBytes>(inbox.value());

  if (!reader.done()) {
    return Result<AddressRecord>::err(ErrCode::InvalidSize, "trailing record bytes");
  }
  return Result<AddressRecord>::ok(std::move(record));
}

FixedBytes<core::kAddressBytes> Address::encode() const {
  FixedBytes<core::kAddressBytes> out{};
  for (std::size_t i = 0; i < core::kHashBytes; ++i) {
    out[i] = record_hash[i];
  }
  for (std::size_t i = 0; i < core::kProviderIdBytes; ++i) {
    out[core::kHashBytes + i] = provider_id[i];
  }
  for (std::size_t i = 0; i < core::kInboxTokenBytes; ++i) {
    out[core::kHashBytes + core::kProviderIdBytes + i] = inbox_token[i];
  }
  return out;
}

Result<Address> Address::decode(ByteView bytes) {
  if (bytes.size() != core::kAddressBytes) {
    return Result<Address>::err(ErrCode::InvalidSize, "address length");
  }
  Address address;
  address.record_hash =
      core::fixed_from_unchecked<core::kHashBytes>(bytes.subspan(0, core::kHashBytes));
  address.provider_id = core::fixed_from_unchecked<core::kProviderIdBytes>(
      bytes.subspan(core::kHashBytes, core::kProviderIdBytes));
  address.inbox_token = core::fixed_from_unchecked<core::kInboxTokenBytes>(
      bytes.subspan(core::kHashBytes + core::kProviderIdBytes, core::kInboxTokenBytes));
  return Result<Address>::ok(std::move(address));
}

FixedBytes<core::kHashBytes> record_hash(const AddressRecord& record) {
  const Bytes encoded = record.encode();
  return crypto::sha3_512(core::Tag::Addr, ByteView{encoded.data(), encoded.size()});
}

Result<AddressRecord> make_address_record(const AddressKeys& keys, ByteView ak,
                                          std::uint32_t diversifier, std::uint64_t valid_until,
                                          ByteView provider_id, ByteView mceliece_public) {
  if (provider_id.size() != core::kProviderIdBytes) {
    return Result<AddressRecord>::err(ErrCode::InvalidSize, "provider id must be 32 bytes");
  }
  if (mceliece_public.size() != core::kMceliecePublicKeyBytes) {
    return Result<AddressRecord>::err(ErrCode::InvalidSize,
                                      "McEliece public key must be 1,047,319 bytes");
  }
  auto tag = owner_tag(ak, diversifier);
  if (!tag) {
    return Result<AddressRecord>::err(tag.code(), "owner tag");
  }
  AddressRecord record;
  record.version = kAddressRecordVersion;
  record.valid_until = valid_until;
  record.owner_tag = tag.value();
  record.mlkem_public = keys.mlkem.public_key;
  record.mceliece_public = core::copy_bytes(mceliece_public);
  record.x448_public = keys.x448.public_key;
  record.provider_id = core::fixed_from_unchecked<core::kProviderIdBytes>(provider_id);
  record.inbox_token = keys.inbox_token;
  return Result<AddressRecord>::ok(std::move(record));
}

Result<Address> address_of(const AddressRecord& record) {
  Address address;
  address.record_hash = record_hash(record);
  address.provider_id = record.provider_id;
  address.inbox_token = record.inbox_token;
  return Result<Address>::ok(address);
}

Status verify_address_record(const AddressRecord& record, const Address& address) {
  // HOLO-KA-4. Compare the hash and the route in constant time.
  const auto computed = record_hash(record);
  if (!core::bytes_equal(core::view_of(computed), core::view_of(address.record_hash))) {
    return core::fail(ErrCode::InvalidEncoding, "address record hash mismatch");
  }
  if (!core::bytes_equal(core::view_of(record.provider_id), core::view_of(address.provider_id))) {
    return core::fail(ErrCode::InvalidEncoding, "address provider mismatch");
  }
  if (!core::bytes_equal(core::view_of(record.inbox_token), core::view_of(address.inbox_token))) {
    return core::fail(ErrCode::InvalidEncoding, "address inbox token mismatch");
  }
  return Status::success();
}

bool may_pay_to(const AddressRecord& record, std::uint64_t current_height,
                std::uint64_t release_window_blocks) noexcept {
  // HOLO-KA-8. Reject before the sum can overflow.
  if (release_window_blocks > UINT64_MAX - current_height) {
    return false;
  }
  return record.valid_until >= current_height + release_window_blocks;
}

Result<core::SecretBytes> ratchet_delivery_seed(ByteView dk_seed, std::uint64_t epochs) {
  if (dk_seed.size() != core::kKeyBytes) {
    return Result<core::SecretBytes>::err(ErrCode::InvalidSize, "dk_seed must be 64 bytes");
  }
  Bytes current = core::copy_bytes(dk_seed);
  for (std::uint64_t i = 0; i < epochs; ++i) {
    Bytes next = crypto::kmac256(ByteView{current.data(), current.size()}, core::Tag::Ratchet,
                                 ByteView{}, core::kKeyBytes);
    core::secure_zero(core::MutByteView{current.data(), current.size()});
    current = std::move(next);
  }
  return Result<core::SecretBytes>::ok(core::SecretBytes{std::move(current)});
}

}  // namespace holocron::keys
