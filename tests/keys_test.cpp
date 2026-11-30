#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/keys/keys.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace keys = holocron::keys;
using core::Byte;
using core::ByteView;
using core::Bytes;

[[nodiscard]] Bytes pattern(std::size_t size, std::uint8_t seed) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<Byte>((i * 31U + seed) & 0xFFU);
  }
  return out;
}

void test_master_secret() {
  // HOLO-KA-1.
  const Bytes seed = pattern(32, 7);
  auto first = keys::create_master_secret(ByteView{seed.data(), seed.size()});
  auto second = keys::create_master_secret(ByteView{seed.data(), seed.size()});
  CHECK(first.ok());
  CHECK(second.ok());
  CHECK_EQ(first.value().bytes.size(), core::kMasterSecretBytes);
  CHECK(!core::bytes_equal(first.value().bytes.view(), second.value().bytes.view()));
}

void test_derivation() {
  // HOLO-KA-2.
  const Bytes ms = pattern(core::kMasterSecretBytes, 1);
  auto keys_a = keys::derive_keys(ByteView{ms.data(), ms.size()});
  auto keys_b = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(keys_a.ok());
  CHECK(keys_b.ok());
  const auto& a = keys_a.value();
  const auto& b = keys_b.value();
  CHECK_EQ(a.sk.size(), core::kKeyBytes);
  CHECK_EQ(a.ak.size(), core::kKeyBytes);
  CHECK_EQ(a.nk.size(), core::kKeyBytes);
  CHECK_EQ(a.dk_seed.size(), core::kKeyBytes);
  CHECK(core::bytes_equal(a.sk.view(), b.sk.view()));
  CHECK(core::bytes_equal(a.ak.view(), b.ak.view()));
  CHECK(!core::bytes_equal(a.sk.view(), a.ak.view()));
  CHECK(!core::bytes_equal(a.ak.view(), a.nk.view()));
  CHECK(!core::bytes_equal(a.sk.view(), a.dk_seed.view()));

  auto too_short = keys::derive_keys(ByteView{ms.data(), ms.size() - 1});
  CHECK(!too_short.ok());
  CHECK_EQ(too_short.code(), core::ErrCode::InvalidSize);
}

void test_owner_tag() {
  const Bytes ms = pattern(core::kMasterSecretBytes, 2);
  auto keys = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(keys.ok());
  auto tag0 = keys::owner_tag(keys.value().ak.view(), 0);
  auto tag0_again = keys::owner_tag(keys.value().ak.view(), 0);
  auto tag1 = keys::owner_tag(keys.value().ak.view(), 1);
  CHECK(tag0.ok());
  CHECK(tag0_again.ok());
  CHECK(tag1.ok());
  CHECK(core::bytes_equal(core::view_of(tag0.value()), core::view_of(tag0_again.value())));
  CHECK(!core::bytes_equal(core::view_of(tag0.value()), core::view_of(tag1.value())));
}

void test_delivery_seeds() {
  const Bytes ms = pattern(core::kMasterSecretBytes, 3);
  auto hierarchy = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(hierarchy.ok());
  auto seeds = keys::derive_delivery_seeds(hierarchy.value().dk_seed.view(), 9);
  CHECK(seeds.ok());
  CHECK_EQ(seeds.value().mlkem_seed.size(), core::kMlKemSeedBytes);
  CHECK_EQ(seeds.value().mceliece_seed.size(), core::kMcelieceSeedBytes);
  CHECK_EQ(seeds.value().x448_seed.size(), core::kX448KeyBytes);

  const auto& s = seeds.value();
  // HOLO-KA-7: no byte range of one seed equals the other seed's prefix, and
  // none is derived from dk_seed with another KEM's tag.
  CHECK(!core::bytes_equal(s.mlkem_seed.view().first(core::kX448KeyBytes),
                           s.x448_seed.view()));
  CHECK(!core::bytes_equal(s.mceliece_seed.view(),
                           s.mlkem_seed.view().first(core::kMcelieceSeedBytes)));
  CHECK(!core::bytes_equal(s.mceliece_seed.view(),
                           s.x448_seed.view().first(core::kMcelieceSeedBytes)));

  auto other = keys::derive_delivery_seeds(hierarchy.value().dk_seed.view(), 10);
  CHECK(other.ok());
  CHECK(!core::bytes_equal(seeds.value().mlkem_seed.view(), other.value().mlkem_seed.view()));
  CHECK(!core::bytes_equal(seeds.value().inbox_token, other.value().inbox_token));
}

void test_address_keys() {
  const Bytes ms = pattern(core::kMasterSecretBytes, 4);
  auto hierarchy = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(hierarchy.ok());
  auto keys = keys::derive_address_keys(hierarchy.value().dk_seed.view(), 5);
  CHECK(keys.ok());
  CHECK_EQ(keys.value().mlkem.public_key.size(), core::kMlKemPublicKeyBytes);
  CHECK_EQ(keys.value().x448.public_key.size(), core::kX448KeyBytes);
  CHECK_EQ(keys.value().mlkem.secret_key.size(), core::kMlKemSecretKeyBytes);

  auto again = keys::derive_address_keys(hierarchy.value().dk_seed.view(), 5);
  CHECK(again.ok());
  CHECK(core::bytes_equal(core::view_of(keys.value().mlkem.public_key),
                          core::view_of(again.value().mlkem.public_key)));
  CHECK(core::bytes_equal(keys.value().inbox_token, again.value().inbox_token));
}

void test_address_record() {
  const Bytes ms = pattern(core::kMasterSecretBytes, 5);
  auto hierarchy = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(hierarchy.ok());
  auto keys = keys::derive_address_keys(hierarchy.value().dk_seed.view(), 2);
  CHECK(keys.ok());

  // No vetted McEliece backend is linked, so the caller supplies the fixed-size
  // public key. A deterministic blob is enough to exercise the encoding.
  const Bytes mceliece = pattern(core::kMceliecePublicKeyBytes, 11);
  const Bytes provider = pattern(core::kProviderIdBytes, 12);
  auto record = keys::make_address_record(keys.value(), hierarchy.value().ak.view(), 2, 1'000'000,
                                          ByteView{provider.data(), provider.size()},
                                          ByteView{mceliece.data(), mceliece.size()});
  CHECK(record.ok());
  const Bytes encoded = record.value().encode();
  CHECK_EQ(encoded.size(), core::kAddressRecordBytes);

  auto decoded = keys::AddressRecord::decode(ByteView{encoded.data(), encoded.size()});
  CHECK(decoded.ok());
  CHECK_EQ(decoded.value().version, keys::kAddressRecordVersion);
  CHECK_EQ(decoded.value().valid_until, 1'000'000U);
  CHECK(core::bytes_equal(core::view_of(decoded.value().owner_tag),
                          core::view_of(record.value().owner_tag)));
  CHECK(decoded.value().mceliece_public.size() == encoded.size() - 1'642 - 56 - 32 - 32);

  auto address = keys::address_of(record.value());
  CHECK(address.ok());
  const auto encoded_address = address.value().encode();
  CHECK_EQ(encoded_address.size(), core::kAddressBytes);

  auto decoded_address =
      keys::Address::decode(ByteView{encoded_address.data(), encoded_address.size()});
  CHECK(decoded_address.ok());
  CHECK(keys::verify_address_record(record.value(), decoded_address.value()).ok());

  // HOLO-KA-4: a substituted record must not verify.
  auto tampered = decoded.value();
  tampered.valid_until += 1;
  CHECK(!keys::verify_address_record(tampered, decoded_address.value()).ok());
}

void test_expiry() {
  // HOLO-KA-8.
  keys::AddressRecord record;
  record.valid_until = 1'000;
  CHECK(keys::may_pay_to(record, 100, 900));
  CHECK(keys::may_pay_to(record, 100, 1));
  CHECK(!keys::may_pay_to(record, 100, 901));
  CHECK(!keys::may_pay_to(record, 1'001, 0));
  CHECK(!keys::may_pay_to(record, UINT64_MAX, 1));
}

void test_ratchet() {
  // HOLO-KA-9 objective.
  const Bytes ms = pattern(core::kMasterSecretBytes, 6);
  auto hierarchy = keys::derive_keys(ByteView{ms.data(), ms.size()});
  CHECK(hierarchy.ok());
  auto e1 = keys::ratchet_delivery_seed(hierarchy.value().dk_seed.view(), 1);
  auto e2 = keys::ratchet_delivery_seed(hierarchy.value().dk_seed.view(), 2);
  auto e1_again = keys::ratchet_delivery_seed(hierarchy.value().dk_seed.view(), 1);
  auto e0 = keys::ratchet_delivery_seed(hierarchy.value().dk_seed.view(), 0);
  CHECK(e0 && e1 && e2 && e1_again.ok());
  CHECK(core::bytes_equal(e0.value().view(), hierarchy.value().dk_seed.view()));
  CHECK(core::bytes_equal(e1.value().view(), e1_again.value().view()));
  CHECK(!core::bytes_equal(e1.value().view(), e2.value().view()));
}

}  // namespace

int main() {
  test_master_secret();
  test_derivation();
  test_owner_tag();
  test_delivery_seeds();
  test_address_keys();
  test_address_record();
  test_expiry();
  test_ratchet();
  return holocron::test::finish();
}
