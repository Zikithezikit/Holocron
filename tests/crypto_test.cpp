// Known-answer and property tests for the cryptographic suite (HOLO-CR-1..6).
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "holocron/core/bytes.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;

using core::Byte;
using core::ByteView;
using core::from_hex;
using core::to_hex;

[[nodiscard]] ByteView view(const core::Bytes& bytes) { return core::ByteView{bytes.data(), bytes.size()}; }

[[nodiscard]] core::Bytes bytes_of(std::string_view text) {
  core::Bytes out(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    out[i] = static_cast<Byte>(static_cast<unsigned char>(text[i]));
  }
  return out;
}

void test_sha3_512_kat() {
  // The tag is part of the hashed message (HOLO-CR-3), so the digest is over
  // "holocron/v1/leaf", not over the empty string.
  const auto empty = holocron::crypto::sha3_512(core::Tag::Leaf, ByteView{});
  CHECK_HEX(to_hex(core::view_of(empty)),
            "ad2d595ebec7d8298419ba7bdd951f866bb5bb171d01908854482b7d23b60fce994c62bc6cef91587896cfc3"
            "9a992379d17abf013e0365ee72b248ca81b103e9");
  const auto data = bytes_of("abc");
  const auto digest = holocron::crypto::sha3_512(core::Tag::Cm, view(data));
  CHECK_HEX(to_hex(core::view_of(digest)),
            "e0293a33395a42fe7302c5132b8ffa1046f689b9f7e22073c9f2a32ddbc6f17ee992510fdde6ee9744d3dff1"
            "3edecd1aa492b937c778960976ebb180968f1d6a");
}

void test_domain_separation() {
  const auto data = bytes_of("same input");
  const auto a = holocron::crypto::sha3_512(core::Tag::Leaf, view(data));
  const auto b = holocron::crypto::sha3_512(core::Tag::Node, view(data));
  CHECK(!(a == b));
  CHECK_EQ(core::tag_text(core::Tag::Leaf), std::string("holocron/v1/leaf"));
  for (const auto& entry : core::detail::kTagTable) {
    CHECK(entry.text.starts_with("holocron/v1/"));
  }
}

void test_shake256_kat() {
  const auto out = holocron::crypto::shake256(core::Tag::Kaiburr, ByteView{}, 64);
  CHECK_HEX(to_hex(view(out)),
            "a58b239835d4767ccb2cd38bd8b23fea78471cc855164f131123ab1fd586e20911e04aaf0db5d2c40028b39"
            "14ec9a11faf5cfb77a0769b604a3eabc95b3fd3fa");
}

void test_kmac256_kat() {
  // SP 800-185 KMAC256, cross-checked against an independent implementation
  // with the protocol tag prefix: key 40..5f, message = tag || 00010203.
  std::array<Byte, 32> key{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<Byte>(0x40 + i);
  }
  const auto data = core::Bytes{Byte{0}, Byte{1}, Byte{2}, Byte{3}};
  const auto mac = holocron::crypto::kmac256(ByteView{key.data(), key.size()}, core::Tag::Nf,
                                             view(data), 64);
  CHECK_HEX(to_hex(view(mac)),
            "9f236680b445bdbab648631d6142c7ec481c7834f47d52d1ee9b80188733cecf24d842ce37623428ea0c3b9"
            "bfe546bc7bfc26a4cd3315e0c4b326f502e5cf531");
  CHECK(holocron::crypto::verify_kmac256(ByteView{key.data(), key.size()}, core::Tag::Nf, {view(data)},
                                         view(mac)));
  auto tampered = mac;
  tampered[0] = static_cast<Byte>(std::to_integer<unsigned char>(tampered[0]) ^ 1U);
  CHECK(!holocron::crypto::verify_kmac256(ByteView{key.data(), key.size()}, core::Tag::Nf,
                                          {view(data)}, view(tampered)));
}

void test_random() {
  std::array<Byte, 64> first{};
  std::array<Byte, 64> second{};
  CHECK(holocron::crypto::random_bytes(core::view_of(first)).ok());
  CHECK(holocron::crypto::random_bytes(core::view_of(second)).ok());
  CHECK(!(first == second));
  bool all_zero = true;
  for (const Byte b : first) {
    all_zero = all_zero && (b == Byte{0});
  }
  CHECK(!all_zero);
}

void test_chacha20() {
  std::array<Byte, 32> key{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<Byte>(i);
  }
  const core::Bytes plaintext = bytes_of("holocron datacron payload");
  const auto encrypted = holocron::crypto::chacha20_zero_nonce(ByteView{key.data(), key.size()},
                                                               view(plaintext));
  CHECK(encrypted.ok());
  if (!encrypted) {
    return;
  }
  CHECK(encrypted.value() != plaintext);
  const auto decrypted = holocron::crypto::chacha20_zero_nonce(ByteView{key.data(), key.size()},
                                                               view(encrypted.value()));
  CHECK(decrypted.ok());
  if (decrypted) {
    CHECK(decrypted.value() == plaintext);
  }
}

void test_x448_rfc7748() {
  // RFC 7748 section 6.2 Diffie-Hellman test vector.
  const auto alice_sk = from_hex(
      "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127a"
      "b1d9ac2d8c0a598726b");
  const auto bob_sk = from_hex(
      "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b0"
      "9d1b0366f10b65173992d");
  const auto expected_shared = from_hex(
      "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c2440308"
      "5d59a449a5037514a879d");
  CHECK(alice_sk.ok() && bob_sk.ok() && expected_shared.ok());
  if (!alice_sk || !bob_sk || !expected_shared) {
    return;
  }
  const auto alice_pub = holocron::crypto::X448::public_key_from_secret(view(alice_sk.value()));
  const auto bob_pub = holocron::crypto::X448::public_key_from_secret(view(bob_sk.value()));
  CHECK(alice_pub.ok() && bob_pub.ok());
  if (!alice_pub || !bob_pub) {
    return;
  }
  const auto shared_a = holocron::crypto::X448::diffie_hellman(view(alice_sk.value()),
                                                               core::view_of(bob_pub.value()));
  const auto shared_b = holocron::crypto::X448::diffie_hellman(view(bob_sk.value()),
                                                               core::view_of(alice_pub.value()));
  CHECK(shared_a.ok() && shared_b.ok());
  if (!shared_a || !shared_b) {
    return;
  }
  CHECK_HEX(to_hex(shared_a.value().view()), to_hex(view(expected_shared.value())));
  CHECK_HEX(to_hex(shared_b.value().view()), to_hex(shared_a.value().view()));
}

void test_ml_kem_roundtrip() {
  std::array<Byte, 64> seed{};
  CHECK(holocron::crypto::random_bytes(core::view_of(seed)).ok());
  const auto pair = holocron::crypto::MlKem1024::keygen(core::view_of(seed));
  CHECK(pair.ok());
  if (!pair) {
    return;
  }
  const auto pair_again = holocron::crypto::MlKem1024::keygen(core::view_of(seed));
  CHECK(pair_again.ok());
  if (pair_again) {
    CHECK(pair.value().public_key == pair_again.value().public_key);
  }
  const holocron::crypto::MlKem1024 kem;
  const auto encapsulated = kem.encapsulate(core::view_of(pair.value().public_key));
  CHECK(encapsulated.ok());
  if (!encapsulated) {
    return;
  }
  CHECK_EQ(encapsulated.value().ciphertext.size(), core::kMlKemCiphertextBytes);
  const auto decapsulated =
      kem.decapsulate(pair.value().secret_key.view(), view(encapsulated.value().ciphertext));
  CHECK(decapsulated.ok());
  if (decapsulated) {
    CHECK(core::bytes_equal(decapsulated.value().view(), encapsulated.value().shared_secret.view()));
  }
  const auto derived = holocron::crypto::MlKem1024::public_key_from_secret(
      pair.value().secret_key.view());
  CHECK(derived.ok() && derived.value() == pair.value().public_key);
  CHECK(!kem.decapsulate(pair.value().secret_key.view(), view(core::Bytes(3))).ok());
}

void test_slh_dsa() {
  const auto pair = holocron::crypto::slh_dsa_keygen();
  CHECK(pair.ok());
  if (!pair) {
    return;
  }
  const core::Bytes message = bytes_of("release 0.1.0");
  const auto signature = holocron::crypto::slh_dsa_sign(pair.value().secret_key.view(), view(message));
  CHECK(signature.ok());
  if (!signature) {
    return;
  }
  CHECK(holocron::crypto::slh_dsa_verify(view(pair.value().public_key), view(message),
                                         view(signature.value()))
            .ok());
  auto tampered = signature.value();
  tampered[0] = static_cast<Byte>(std::to_integer<unsigned char>(tampered[0]) ^ 1U);
  CHECK(!holocron::crypto::slh_dsa_verify(view(pair.value().public_key), view(message),
                                          view(tampered))
             .ok());
}

}  // namespace

int main() {
  test_sha3_512_kat();
  test_domain_separation();
  test_shake256_kat();
  test_kmac256_kat();
  test_random();
  test_chacha20();
  test_x448_rfc7748();
  test_ml_kem_roundtrip();
  test_slh_dsa();
  return holocron::test::finish();
}
