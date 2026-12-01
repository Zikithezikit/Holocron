// Network layer tests (HOLO-NW-1..8): directory encoding and verification,
// entry-node selection and constant-rate packet sending.
#include "holocron/net/net.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/crypto/crypto.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace crypto = holocron::crypto;
namespace net = holocron::net;

using core::Byte;
using core::ByteView;

constexpr std::size_t kX25519Bytes = 32;

[[nodiscard]] ByteView view_of(const core::Bytes& bytes) {
  return ByteView{bytes.data(), bytes.size()};
}

[[nodiscard]] core::Bytes bytes_of(std::string_view text) {
  core::Bytes out(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    out[i] = static_cast<Byte>(static_cast<unsigned char>(text[i]));
  }
  return out;
}

[[nodiscard]] core::Bytes filled(std::size_t size, Byte start) {
  const auto start_value = static_cast<std::size_t>(static_cast<unsigned char>(start));
  core::Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<Byte>(static_cast<unsigned char>((start_value + i) & 0xFFU));
  }
  return out;
}

[[nodiscard]] bool all_zero(ByteView bytes) {
  return std::ranges::all_of(bytes, [](Byte byte) { return byte == Byte{0}; });
}

[[nodiscard]] net::MixNode make_node(std::string_view identity, std::uint8_t layer) {
  net::MixNode node;
  node.identity = bytes_of(identity);
  node.mlkem_public =
      filled(core::kMlKemPublicKeyBytes, static_cast<Byte>(static_cast<unsigned char>(layer + 1)));
  node.x25519_public =
      filled(kX25519Bytes, static_cast<Byte>(static_cast<unsigned char>(layer + 7)));
  node.layer = layer;
  node.operator_id = bytes_of("operator-a");
  node.network_id = bytes_of("network-a");
  return node;
}

[[nodiscard]] net::DirectoryDocument make_directory(std::uint64_t epoch) {
  net::DirectoryDocument document;
  document.epoch = epoch;
  document.nodes.push_back(make_node("node-a", 0));
  document.nodes.push_back(make_node("node-b", 2));
  return document;
}

// Raw body with caller-chosen key lengths, for decoder negative tests.
[[nodiscard]] core::Bytes raw_directory(std::size_t mlkem_len, std::size_t x25519_len) {
  core::Writer writer;
  writer.u64(7);
  writer.u32(1);
  writer.u32(0);  // identity
  writer.u32(static_cast<std::uint32_t>(mlkem_len));
  writer.zeros(mlkem_len);
  writer.u32(static_cast<std::uint32_t>(x25519_len));
  writer.zeros(x25519_len);
  writer.u8(0);   // layer
  writer.u32(0);  // operator_id
  writer.u32(0);  // network_id
  return writer.take();
}

void test_directory_roundtrip() {
  const auto document = make_directory(42);
  const auto encoded = net::encode_directory(document);
  CHECK(encoded.ok());
  if (!encoded) {
    return;
  }

  const auto decoded = net::decode_directory(view_of(encoded.value()));
  CHECK(decoded.ok());
  if (!decoded) {
    return;
  }
  CHECK_EQ(decoded.value().epoch, std::uint64_t{42});
  CHECK_EQ(decoded.value().nodes.size(), std::size_t{2});
  if (decoded.value().nodes.size() != 2) {
    return;
  }
  const auto& first = decoded.value().nodes[0];
  const auto& second = decoded.value().nodes[1];
  CHECK(first.identity == document.nodes[0].identity);
  CHECK(first.mlkem_public == document.nodes[0].mlkem_public);
  CHECK(first.x25519_public == document.nodes[0].x25519_public);
  CHECK_EQ(first.layer, std::uint8_t{0});
  CHECK(first.operator_id == document.nodes[0].operator_id);
  CHECK(first.network_id == document.nodes[0].network_id);
  CHECK(second.identity == document.nodes[1].identity);
  CHECK_EQ(second.layer, std::uint8_t{2});

  // Re-encoding the decoded document reproduces the exact bytes.
  const auto reencoded = net::encode_directory(decoded.value());
  CHECK(reencoded.ok());
  if (reencoded) {
    CHECK(reencoded.value() == encoded.value());
  }
}

void test_directory_rejects_malformed() {
  const auto document = make_directory(1);
  const auto encoded = net::encode_directory(document);
  CHECK(encoded.ok());
  if (!encoded) {
    return;
  }
  const auto& bytes = encoded.value();

  // Truncation at every structural boundary and in the middle of the body.
  for (const std::size_t cut :
       {std::size_t{0}, std::size_t{1}, std::size_t{7}, std::size_t{8}, std::size_t{12},
        std::size_t{13}, std::size_t{16}, std::size_t{20}, bytes.size() / 2, bytes.size() - 1}) {
    const auto decoded = net::decode_directory(ByteView{bytes.data(), cut});
    CHECK(!decoded.ok());
  }

  // Trailing bytes are not accepted.
  auto trailing = bytes;
  trailing.push_back(Byte{0});
  CHECK(!net::decode_directory(view_of(trailing)).ok());

  // Wrong ML-KEM-1024 or X25519 key length fails, on encode and on decode.
  auto bad_mlkem = document;
  bad_mlkem.nodes[0].mlkem_public.resize(core::kMlKemPublicKeyBytes - 1);
  CHECK(!net::encode_directory(bad_mlkem).ok());
  auto bad_x25519 = document;
  bad_x25519.nodes[0].x25519_public.resize(kX25519Bytes - 1);
  CHECK(!net::encode_directory(bad_x25519).ok());

  const auto short_mlkem = raw_directory(core::kMlKemPublicKeyBytes - 1, kX25519Bytes);
  CHECK(!net::decode_directory(view_of(short_mlkem)).ok());
  const auto short_x25519 = raw_directory(core::kMlKemPublicKeyBytes, kX25519Bytes - 1);
  CHECK(!net::decode_directory(view_of(short_x25519)).ok());
  const auto long_x25519 = raw_directory(core::kMlKemPublicKeyBytes, kX25519Bytes + 1);
  CHECK(!net::decode_directory(view_of(long_x25519)).ok());

  // Layer 3 does not exist (only 0, 1 and 2).
  auto bad_layer = document;
  bad_layer.nodes[0].layer = 3;
  CHECK(!net::encode_directory(bad_layer).ok());

  // Node count above the bound fails before any allocation.
  core::Writer overflow;
  overflow.u64(1);
  overflow.u32(100'001);
  CHECK(!net::decode_directory(view_of(overflow.data())).ok());
}

void test_directory_hash() {
  const auto document = make_directory(9);
  const auto encoded = net::encode_directory(document);
  CHECK(encoded.ok());
  if (!encoded) {
    return;
  }
  const auto first = net::directory_hash(view_of(encoded.value()));
  const auto second = net::directory_hash(view_of(encoded.value()));
  CHECK(first == second);

  auto changed = document;
  changed.epoch = 10;
  const auto changed_encoded = net::encode_directory(changed);
  CHECK(changed_encoded.ok());
  if (changed_encoded) {
    CHECK(!(net::directory_hash(view_of(changed_encoded.value())) == first));
  }
}

void test_signature_threshold() {
  const auto pair_a = crypto::slh_dsa_keygen();
  const auto pair_b = crypto::slh_dsa_keygen();
  CHECK(pair_a.ok());
  CHECK(pair_b.ok());
  if (!pair_a || !pair_b) {
    return;
  }

  const auto encoded = net::encode_directory(make_directory(3));
  CHECK(encoded.ok());
  if (!encoded) {
    return;
  }
  const auto signature_a =
      crypto::slh_dsa_sign(pair_a.value().secret_key.view(), view_of(encoded.value()));
  const auto signature_b =
      crypto::slh_dsa_sign(pair_b.value().secret_key.view(), view_of(encoded.value()));
  CHECK(signature_a.ok());
  CHECK(signature_b.ok());
  if (!signature_a || !signature_b) {
    return;
  }

  std::vector<core::Bytes> signatures;
  signatures.push_back(signature_a.value());
  signatures.push_back(signature_b.value());
  std::vector<core::Bytes> keys;
  keys.push_back(pair_a.value().public_key);
  keys.push_back(pair_b.value().public_key);

  CHECK(net::verify_directory_signatures(view_of(encoded.value()), signatures, keys, 1).ok());
  CHECK(net::verify_directory_signatures(view_of(encoded.value()), signatures, keys, 2).ok());

  // A threshold above the authority count is a configuration error.
  const auto too_many =
      net::verify_directory_signatures(view_of(encoded.value()), signatures, keys, 3);
  CHECK(!too_many.ok());
  CHECK_EQ(too_many.code(), core::ErrCode::InvalidArgument);

  // Zero threshold and zero keys are rejected.
  CHECK(!net::verify_directory_signatures(view_of(encoded.value()), signatures, keys, 0).ok());
  CHECK(!net::verify_directory_signatures(view_of(encoded.value()), signatures, {}, 1).ok());

  // Fewer signatures than the threshold cannot pass.
  const std::vector<core::Bytes> one_signature{signature_a.value()};
  CHECK(!net::verify_directory_signatures(view_of(encoded.value()), one_signature, keys, 2).ok());

  // A tampered body fails even with a valid authority signature.
  auto tampered = encoded.value();
  tampered[tampered.size() / 2] =
      static_cast<Byte>(std::to_integer<unsigned char>(tampered[tampered.size() / 2]) ^ 1U);
  const auto tampered_status =
      net::verify_directory_signatures(view_of(tampered), one_signature, keys, 1);
  CHECK(!tampered_status.ok());
  CHECK_EQ(tampered_status.code(), core::ErrCode::ThresholdNotMet);

  // No signatures at all fails.
  const std::vector<core::Bytes> none;
  const auto none_status =
      net::verify_directory_signatures(view_of(encoded.value()), none, keys, 1);
  CHECK(!none_status.ok());
  CHECK_EQ(none_status.code(), core::ErrCode::ThresholdNotMet);
}

void test_directory_on_chain() {
  const auto encoded = net::encode_directory(make_directory(11));
  CHECK(encoded.ok());
  if (!encoded) {
    return;
  }
  const auto hash = net::directory_hash(view_of(encoded.value()));

  const std::vector<core::FixedBytes<core::kHashBytes>> empty;
  CHECK(!net::directory_is_on_chain(hash, empty));

  const std::vector<core::FixedBytes<core::kHashBytes>> chain{hash};
  CHECK(net::directory_is_on_chain(hash, chain));

  const auto other_encoded = net::encode_directory(make_directory(12));
  CHECK(other_encoded.ok());
  if (other_encoded) {
    const auto other = net::directory_hash(view_of(other_encoded.value()));
    const std::vector<core::FixedBytes<core::kHashBytes>> other_chain{other};
    CHECK(!net::directory_is_on_chain(hash, other_chain));
    const std::vector<core::FixedBytes<core::kHashBytes>> mixed_chain{other, hash};
    CHECK(net::directory_is_on_chain(hash, mixed_chain));
  }
}

void test_choose_entry_node() {
  core::Bytes block_hash(core::kHashBytes, Byte{0});
  block_hash[0] = Byte{7};
  const auto first = net::choose_entry_node(view_of(block_hash), 3);
  CHECK(first.ok());
  if (first) {
    CHECK_EQ(first.value(), std::size_t{1});
  }
  const auto repeat = net::choose_entry_node(view_of(block_hash), 3);
  CHECK(repeat.ok());
  if (repeat && first) {
    CHECK_EQ(repeat.value(), first.value());
  }

  auto other_hash = block_hash;
  other_hash[0] = Byte{8};
  const auto other = net::choose_entry_node(view_of(other_hash), 3);
  CHECK(other.ok());
  if (other && first) {
    CHECK(!(other.value() == first.value()));
    CHECK_EQ(other.value(), std::size_t{2});
  }

  // Little-endian interpretation of the first eight bytes.
  core::Bytes le_hash(core::kHashBytes, Byte{0});
  le_hash[1] = Byte{1};  // 256, and 256 % 10 == 6.
  const auto le = net::choose_entry_node(view_of(le_hash), 10);
  CHECK(le.ok());
  if (le) {
    CHECK_EQ(le.value(), std::size_t{6});
  }

  CHECK(!net::choose_entry_node(view_of(block_hash), 0).ok());
  const core::Bytes short_hash(7, Byte{0});
  CHECK(!net::choose_entry_node(view_of(short_hash), 3).ok());
}

class RecordingTransport final : public net::PacketTransport {
 public:
  [[nodiscard]] std::string_view name() const noexcept override { return "recording"; }

  [[nodiscard]] core::Status send(ByteView packet) override {
    sent_.push_back(core::copy_bytes(packet));
    return core::Status::success();
  }

  [[nodiscard]] core::Status send_loop(ByteView packet) override {
    loops_.push_back(core::copy_bytes(packet));
    return core::Status::success();
  }

  [[nodiscard]] const std::vector<core::Bytes>& sent() const noexcept { return sent_; }
  [[nodiscard]] const std::vector<core::Bytes>& loops() const noexcept { return loops_; }

 private:
  std::vector<core::Bytes> sent_;
  std::vector<core::Bytes> loops_;
};

void test_fit_one_packet() {
  RecordingTransport transport;
  const net::RateSchedule schedule{.slot_micros = 1'000, .packet_bytes = 16};
  const net::ConstantRateSender sender(schedule, transport);

  const auto short_message = bytes_of("hi");
  const auto padded = sender.fit_one_packet(view_of(short_message));
  CHECK(padded.ok());
  if (padded) {
    CHECK_EQ(padded.value().size(), std::size_t{16});
    CHECK(core::bytes_equal(view_of(padded.value()).first(2), view_of(short_message)));
    CHECK(all_zero(view_of(padded.value()).subspan(2)));
  }

  const auto exact_message = filled(16, Byte{5});
  const auto exact = sender.fit_one_packet(view_of(exact_message));
  CHECK(exact.ok());
  if (exact) {
    CHECK(exact.value() == exact_message);
  }

  const auto oversized = sender.fit_one_packet(view_of(filled(17, Byte{0})));
  CHECK(!oversized.ok());
  CHECK_EQ(oversized.code(), core::ErrCode::OutOfRange);

  RecordingTransport zero_transport;
  const net::ConstantRateSender zero_sender(
      net::RateSchedule{.slot_micros = 1'000, .packet_bytes = 0}, zero_transport);
  const auto zero = zero_sender.fit_one_packet(view_of(short_message));
  CHECK(!zero.ok());
  CHECK_EQ(zero.code(), core::ErrCode::InvalidArgument);
}

void test_constant_rate_sending() {
  RecordingTransport transport;
  const net::RateSchedule schedule{.slot_micros = 1'000, .packet_bytes = 16};
  net::ConstantRateSender sender(schedule, transport);

  const auto message = bytes_of("hello");
  CHECK(sender.tick(view_of(message)).ok());
  CHECK_EQ(transport.sent().size(), std::size_t{1});
  if (!transport.sent().empty()) {
    CHECK_EQ(transport.sent()[0].size(), std::size_t{16});
    CHECK(
        core::bytes_equal(ByteView{transport.sent()[0].data(), message.size()}, view_of(message)));
  }

  CHECK(sender.tick_idle().ok());
  CHECK_EQ(transport.sent().size(), std::size_t{2});
  if (transport.sent().size() == 2) {
    CHECK_EQ(transport.sent()[1].size(), std::size_t{16});
    CHECK(all_zero(view_of(transport.sent()[1])));
  }

  CHECK(sender.tick(view_of(filled(16, Byte{1}))).ok());
  CHECK_EQ(transport.sent().size(), std::size_t{3});
  if (transport.sent().size() == 3) {
    CHECK_EQ(transport.sent()[2].size(), std::size_t{16});
  }

  // An oversized message is rejected and nothing is sent.
  CHECK(!sender.tick(view_of(filled(17, Byte{0}))).ok());
  CHECK_EQ(transport.sent().size(), std::size_t{3});

  // Cover traffic still requires a real packet size.
  RecordingTransport zero_transport;
  net::ConstantRateSender zero_sender(net::RateSchedule{.slot_micros = 1'000, .packet_bytes = 0},
                                      zero_transport);
  CHECK(!zero_sender.tick_idle().ok());
  CHECK(zero_transport.sent().empty());
}

void test_constant_rate_polling() {
  RecordingTransport transport;
  const net::RateSchedule schedule{.slot_micros = 1'000, .packet_bytes = 16};
  net::ConstantRatePoller poller(schedule, transport);

  CHECK(poller.poll().ok());
  CHECK_EQ(transport.sent().size(), std::size_t{1});
  if (!transport.sent().empty()) {
    CHECK_EQ(transport.sent()[0].size(), std::size_t{16});
    CHECK(all_zero(view_of(transport.sent()[0])));
  }
  CHECK(poller.poll().ok());
  CHECK_EQ(transport.sent().size(), std::size_t{2});

  RecordingTransport zero_transport;
  net::ConstantRatePoller zero_poller(net::RateSchedule{.slot_micros = 1'000, .packet_bytes = 0},
                                      zero_transport);
  CHECK(!zero_poller.poll().ok());
  CHECK(zero_transport.sent().empty());
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape): checks guard every Result::value() call.
  test_directory_roundtrip();
  test_directory_rejects_malformed();
  test_directory_hash();
  test_signature_threshold();
  test_directory_on_chain();
  test_choose_entry_node();
  test_fit_one_packet();
  test_constant_rate_sending();
  test_constant_rate_polling();
  return holocron::test::finish();
}
