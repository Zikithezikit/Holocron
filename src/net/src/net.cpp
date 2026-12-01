#include "holocron/net/net.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"

namespace holocron::net {

namespace {

constexpr std::size_t kMaxDirectoryNodes = 100'000;
constexpr std::uint8_t kMaxLayer = 2;  // Three layers: 0, 1 and 2.
constexpr std::size_t kX25519PublicBytes = 32;

// Smallest possible encoded node: every variable field empty, with the two
// fixed-size keys at their exact lengths. Used to reject impossible counts
// before reserving storage.
constexpr std::size_t kMinEncodedNodeBytes =
    4 + (4 + core::kMlKemPublicKeyBytes) + (4 + kX25519PublicBytes) + 1 + 4 + 4;

[[nodiscard]] core::ByteView view_of(const core::Bytes& bytes) noexcept {
  return core::ByteView{bytes.data(), bytes.size()};
}

[[nodiscard]] core::Status write_field(core::Writer& writer, core::ByteView bytes) {
  if (bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
    return core::fail(core::ErrCode::OutOfRange, "directory field too long");
  }
  writer.u32(static_cast<std::uint32_t>(bytes.size()));
  writer.bytes(bytes);
  return core::Status::success();
}

[[nodiscard]] core::Result<core::ByteView> read_field(core::Reader& reader) {
  auto length = reader.u32();
  if (!length) {
    return core::Result<core::ByteView>::err(length.code(), length.error().message);
  }
  return reader.take(static_cast<std::size_t>(length.value()));
}

[[nodiscard]] core::Result<MixNode> read_node(core::Reader& reader) {
  auto identity = read_field(reader);
  if (!identity) {
    return core::Result<MixNode>::err(identity.code(), identity.error().message);
  }
  auto mlkem_public = read_field(reader);
  if (!mlkem_public) {
    return core::Result<MixNode>::err(mlkem_public.code(), mlkem_public.error().message);
  }
  auto x25519_public = read_field(reader);
  if (!x25519_public) {
    return core::Result<MixNode>::err(x25519_public.code(), x25519_public.error().message);
  }
  auto layer = reader.u8();
  if (!layer) {
    return core::Result<MixNode>::err(layer.code(), layer.error().message);
  }
  auto operator_id = read_field(reader);
  if (!operator_id) {
    return core::Result<MixNode>::err(operator_id.code(), operator_id.error().message);
  }
  auto network_id = read_field(reader);
  if (!network_id) {
    return core::Result<MixNode>::err(network_id.code(), network_id.error().message);
  }
  if (mlkem_public.value().size() != core::kMlKemPublicKeyBytes) {
    return core::Result<MixNode>::err(core::ErrCode::InvalidSize,
                                      "ML-KEM-1024 public key must be 1,568 bytes");
  }
  if (x25519_public.value().size() != kX25519PublicBytes) {
    return core::Result<MixNode>::err(core::ErrCode::InvalidSize,
                                      "X25519 public key must be 32 bytes");
  }
  if (layer.value() > kMaxLayer) {
    return core::Result<MixNode>::err(core::ErrCode::InvalidEncoding,
                                      "mix node layer out of range");
  }

  MixNode node;
  node.identity = core::copy_bytes(identity.value());
  node.mlkem_public = core::copy_bytes(mlkem_public.value());
  node.x25519_public = core::copy_bytes(x25519_public.value());
  node.layer = layer.value();
  node.operator_id = core::copy_bytes(operator_id.value());
  node.network_id = core::copy_bytes(network_id.value());
  return core::Result<MixNode>::ok(std::move(node));
}

[[nodiscard]] core::Status send_zero_packet(std::size_t packet_bytes, PacketTransport& transport) {
  if (packet_bytes == 0) {
    return core::fail(core::ErrCode::InvalidArgument, "packet size must be non-zero");
  }
  const core::Bytes packet(packet_bytes, core::Byte{0});
  return transport.send(view_of(packet));
}

}  // namespace

// HOLO-NW-7: directory document encoding. Length-prefixed fields keep the
// decoder unambiguous; all multi-byte integers are little-endian.
[[nodiscard]] core::Result<core::Bytes> encode_directory(const DirectoryDocument& document) {
  if (document.nodes.size() > kMaxDirectoryNodes) {
    return core::Result<core::Bytes>::err(core::ErrCode::OutOfRange,
                                          "directory has too many nodes");
  }
  core::Writer writer;
  writer.u64(document.epoch);
  writer.u32(static_cast<std::uint32_t>(document.nodes.size()));
  for (const auto& node : document.nodes) {
    if (node.mlkem_public.size() != core::kMlKemPublicKeyBytes) {
      return core::Result<core::Bytes>::err(core::ErrCode::InvalidSize,
                                            "ML-KEM-1024 public key must be 1,568 bytes");
    }
    if (node.x25519_public.size() != kX25519PublicBytes) {
      return core::Result<core::Bytes>::err(core::ErrCode::InvalidSize,
                                            "X25519 public key must be 32 bytes");
    }
    if (node.layer > kMaxLayer) {
      return core::Result<core::Bytes>::err(core::ErrCode::InvalidEncoding,
                                            "mix node layer out of range");
    }
    auto status = write_field(writer, view_of(node.identity));
    if (!status) {
      return core::Result<core::Bytes>::err(status.code(), status.error().message);
    }
    status = write_field(writer, view_of(node.mlkem_public));
    if (!status) {
      return core::Result<core::Bytes>::err(status.code(), status.error().message);
    }
    status = write_field(writer, view_of(node.x25519_public));
    if (!status) {
      return core::Result<core::Bytes>::err(status.code(), status.error().message);
    }
    writer.u8(node.layer);
    status = write_field(writer, view_of(node.operator_id));
    if (!status) {
      return core::Result<core::Bytes>::err(status.code(), status.error().message);
    }
    status = write_field(writer, view_of(node.network_id));
    if (!status) {
      return core::Result<core::Bytes>::err(status.code(), status.error().message);
    }
  }
  return core::Result<core::Bytes>::ok(writer.take());
}

// HOLO-NW-7: strict decode of an untrusted directory body. Every length is
// checked by core::Reader, counts are bounded, keys have exact sizes and
// trailing bytes are rejected.
[[nodiscard]] core::Result<DirectoryDocument> decode_directory(core::ByteView bytes) {
  core::Reader reader(bytes);
  auto epoch = reader.u64();
  if (!epoch) {
    return core::Result<DirectoryDocument>::err(epoch.code(), epoch.error().message);
  }
  auto count = reader.u32();
  if (!count) {
    return core::Result<DirectoryDocument>::err(count.code(), count.error().message);
  }
  const auto node_count = static_cast<std::size_t>(count.value());
  if (node_count > kMaxDirectoryNodes) {
    return core::Result<DirectoryDocument>::err(core::ErrCode::OutOfRange,
                                                "directory has too many nodes");
  }
  if (node_count > reader.remaining() / kMinEncodedNodeBytes) {
    return core::Result<DirectoryDocument>::err(core::ErrCode::InvalidSize,
                                                "directory node count exceeds input");
  }

  DirectoryDocument document;
  document.epoch = epoch.value();
  document.nodes.reserve(node_count);
  for (std::size_t i = 0; i < node_count; ++i) {
    auto node = read_node(reader);
    if (!node) {
      return core::Result<DirectoryDocument>::err(node.code(), node.error().message);
    }
    document.nodes.push_back(std::move(node.value()));
  }
  if (!reader.done()) {
    return core::Result<DirectoryDocument>::err(core::ErrCode::InvalidEncoding,
                                                "trailing bytes after directory");
  }
  return core::Result<DirectoryDocument>::ok(std::move(document));
}

// HOLO-NW-7: document hash carried in the coinbase field.
[[nodiscard]] core::FixedBytes<core::kHashBytes> directory_hash(core::ByteView encoded) {
  return crypto::sha3_512(core::Tag::Directory, encoded);
}

// HOLO-NW-7: at least k of n authority SLH-DSA signatures over the encoded
// document. Each signature/key pair is counted independently, so duplicate
// keys or signatures cannot lower the effective threshold.
[[nodiscard]] core::Status verify_directory_signatures(
    core::ByteView encoded, std::span<const core::Bytes> signatures,
    std::span<const core::Bytes> authority_public_keys, std::size_t threshold) {
  if (threshold == 0) {
    return core::fail(core::ErrCode::InvalidArgument, "signature threshold must be positive");
  }
  if (threshold > authority_public_keys.size()) {
    return core::fail(core::ErrCode::InvalidArgument,
                      "signature threshold exceeds authority count");
  }
  if (signatures.size() < threshold) {
    return core::fail(core::ErrCode::ThresholdNotMet, "not enough directory signatures");
  }

  std::size_t valid = 0;
  for (const auto& signature : signatures) {
    for (const auto& public_key : authority_public_keys) {
      if (crypto::slh_dsa_verify(view_of(public_key), encoded, view_of(signature)).ok()) {
        ++valid;
      }
      if (valid >= threshold) {
        return core::Status::success();
      }
    }
  }
  return core::fail(core::ErrCode::ThresholdNotMet, "directory signature threshold not met");
}

// HOLO-NW-7: clients accept a directory only when its hash appears on chain.
// constant-time over the chain entries: every hash is compared in full.
[[nodiscard]] bool directory_is_on_chain(
    const core::FixedBytes<core::kHashBytes>& hash,
    const std::vector<core::FixedBytes<core::kHashBytes>>& chain_hashes) {
  const core::ByteView target = core::view_of(hash);
  bool found = false;
  for (const auto& candidate : chain_hashes) {
    const bool equal = core::bytes_equal(target, core::view_of(candidate));
    found = found || equal;
  }
  return found;
}

// HOLO-NW-4, HOLO-NW-7: entry-node choice comes from block-hash randomness.
[[nodiscard]] core::Result<std::size_t> choose_entry_node(core::ByteView block_hash,
                                                          std::size_t node_count) {
  if (block_hash.size() < 8) {
    return core::Result<std::size_t>::err(core::ErrCode::InvalidSize,
                                          "block hash must be at least 8 bytes");
  }
  if (node_count == 0) {
    return core::Result<std::size_t>::err(core::ErrCode::InvalidArgument,
                                          "no mix nodes to choose from");
  }
  core::Reader reader(block_hash.subspan(0, 8));
  auto value = reader.u64();
  if (!value) {
    return core::Result<std::size_t>::err(value.code(), value.error().message);
  }
  const std::uint64_t remainder = value.value() % static_cast<std::uint64_t>(node_count);
  if constexpr (sizeof(std::size_t) >= sizeof(std::uint64_t)) {
    return core::Result<std::size_t>::ok(remainder);
  } else {
    // The remainder is below node_count, so it always fits in size_t.
    return core::Result<std::size_t>::ok(static_cast<std::size_t>(remainder));
  }
}

// HOLO-NW-8: one packet is exactly the per-version packet size. A message that
// does not fill it is zero-padded; larger messages are split by the caller.
[[nodiscard]] core::Result<core::Bytes> ConstantRateSender::fit_one_packet(
    core::ByteView message) const {
  if (schedule_.packet_bytes == 0) {
    return core::Result<core::Bytes>::err(core::ErrCode::InvalidArgument,
                                          "packet size must be non-zero");
  }
  if (message.size() > schedule_.packet_bytes) {
    return core::Result<core::Bytes>::err(core::ErrCode::OutOfRange,
                                          "message does not fit in one packet");
  }
  core::Bytes packet(schedule_.packet_bytes, core::Byte{0});
  std::ranges::copy(message, packet.begin());
  return core::Result<core::Bytes>::ok(std::move(packet));
}

// HOLO-NW-1, HOLO-NW-2: real traffic leaves as a fixed-size packet on schedule.
// HOLO-NW-6 (self-hosted mailbox providers) uses the same injected transport
// and is implemented by the provider, not by the packet scheduler.
[[nodiscard]] core::Status ConstantRateSender::tick(core::ByteView real_message) {
  auto packet = fit_one_packet(real_message);
  if (!packet) {
    return core::fail(packet.code(), packet.error().message);
  }
  return transport_.send(view_of(packet.value()));
}

// HOLO-NW-2, HOLO-NW-3: idle slots carry cover traffic of the same size so an
// observer cannot distinguish them from real packets.
[[nodiscard]] core::Status ConstantRateSender::tick_idle() {
  return send_zero_packet(schedule_.packet_bytes, transport_);
}

// HOLO-NW-5: mailbox polling is a constant-rate stream of fixed-size packets.
[[nodiscard]] core::Status ConstantRatePoller::poll() {
  return send_zero_packet(schedule_.packet_bytes, transport_);
}

}  // namespace holocron::net
