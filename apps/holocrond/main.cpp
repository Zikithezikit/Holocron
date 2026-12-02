// Full node (spec: System overview, Architecture). Handles public data only:
// it parses transactions and directory documents, computes hashes and fees, and
// never links the wallet key hierarchy.
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

#include "cli.hpp"
#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/net/net.hpp"
#include "holocron/tx/tx.hpp"

namespace {

using holocron::app::kExitFailure;
using holocron::app::kExitOk;
using holocron::app::kExitUsage;
using holocron::core::ByteView;

void print_usage(std::ostream& out) {
  out << "holocrond " << holocron::core::kSpecVersion << "\n"
      << "\n"
      << "Commands:\n"
      << "  help\n"
      << "  version\n"
      << "  tx <hex|->                         Parse a transaction and print public fields.\n"
      << "  fee <base-fee> <tier>              Compute base fee + tip for a tier.\n"
      << "  base-fee <prev> <used> <capacity> [floor]\n"
      << "                                     Compute the next epoch base fee.\n"
      << "  stamp <tx-hex|-> <nonce> <bits>    Print the transaction PoW stamp input.\n"
      << "  directory decode <hex|->           Decode a mixnet directory document.\n"
      << "  directory hash <hex|->             Print a directory document hash.\n"
      << "  directory roundtrip <hex|->        Check that a document re-encodes exactly.\n"
      << "\n"
      << "A hex argument of '-' reads one line from standard input.\n";
}

[[nodiscard]] ByteView view_of_bytes(const holocron::core::Bytes& bytes) noexcept {
  return ByteView{bytes.data(), bytes.size()};
}

int command_tx(std::span<const std::string_view> args) {
  if (args.size() != 1) {
    std::cerr << "usage: holocrond tx <hex|->\n";
    return kExitUsage;
  }
  const auto raw = holocron::app::read_hex(args[0]);
  if (!raw) {
    holocron::app::print_error("tx", raw.error());
    return kExitFailure;
  }
  const auto parsed = holocron::tx::Transaction::parse(view_of_bytes(raw.value()));
  if (!parsed) {
    holocron::app::print_error("tx", parsed.error());
    return kExitFailure;
  }
  const auto& transaction = parsed.value();
  const auto& inputs = transaction.public_inputs();
  const auto txid = transaction.id();
  const auto hash = holocron::tx::sighash(inputs);

  std::cout << "encoded-size: " << raw.value().size() << '\n'
            << "proof-size: " << transaction.proof().size() << '\n'
            << "version: " << inputs.version << '\n'
            << "tier: " << static_cast<unsigned int>(inputs.tier) << '\n'
            << "txid: " << holocron::core::to_hex(holocron::core::view_of(txid)) << '\n'
            << "sighash: " << holocron::core::to_hex(holocron::core::view_of(hash)) << '\n'
            << "anchor: " << holocron::core::to_hex(holocron::core::view_of(inputs.anchor)) << '\n'
            << "nf1: " << holocron::core::to_hex(holocron::core::view_of(inputs.nf1)) << '\n'
            << "nf2: " << holocron::core::to_hex(holocron::core::view_of(inputs.nf2)) << '\n'
            << "leaf1: " << holocron::core::to_hex(holocron::core::view_of(inputs.leaf1)) << '\n'
            << "leaf2: " << holocron::core::to_hex(holocron::core::view_of(inputs.leaf2)) << '\n';

  const auto cheap = holocron::tx::check_cheap(inputs);
  if (!cheap) {
    holocron::app::print_error("tx cheap checks", cheap.error());
    return kExitFailure;
  }
  return kExitOk;
}

int command_fee(std::span<const std::string_view> args) {
  if (args.size() != 2) {
    std::cerr << "usage: holocrond fee <base-fee> <tier>\n";
    return kExitUsage;
  }
  const auto base_fee = holocron::app::parse_u64(args[0]);
  const auto tier = holocron::app::parse_u8(args[1]);
  if (!base_fee.has_value() || !tier.has_value()) {
    std::cerr << "fee: expected a base fee and a tier from 0 to 3\n";
    return kExitUsage;
  }
  const auto fee = holocron::tx::transaction_fee(base_fee.value(), tier.value());
  if (!fee) {
    holocron::app::print_error("fee", fee.error());
    return kExitFailure;
  }
  std::cout << fee.value() << '\n';
  return kExitOk;
}

int command_base_fee(std::span<const std::string_view> args) {
  if (args.size() != 3 && args.size() != 4) {
    std::cerr << "usage: holocrond base-fee <prev> <used> <capacity> [floor]\n";
    return kExitUsage;
  }
  const auto previous = holocron::app::parse_u64(args[0]);
  const auto used = holocron::app::parse_u64(args[1]);
  const auto capacity = holocron::app::parse_u64(args[2]);
  if (!previous.has_value() || !used.has_value() || !capacity.has_value()) {
    std::cerr << "base-fee: expected three unsigned integers\n";
    return kExitUsage;
  }
  holocron::tx::FeePolicy policy{};
  if (args.size() == 4) {
    const auto floor = holocron::app::parse_u64(args[3]);
    if (!floor.has_value()) {
      std::cerr << "base-fee: floor must be an unsigned integer\n";
      return kExitUsage;
    }
    policy.floor = floor.value();
  }
  const auto next =
      holocron::tx::next_base_fee(previous.value(), used.value(), capacity.value(), policy);
  if (!next) {
    holocron::app::print_error("base-fee", next.error());
    return kExitFailure;
  }
  std::cout << next.value() << '\n';
  return kExitOk;
}

int command_stamp(std::span<const std::string_view> args) {
  if (args.size() != 3) {
    std::cerr << "usage: holocrond stamp <tx-hex|-> <nonce> <difficulty-bits>\n";
    return kExitUsage;
  }
  const auto raw = holocron::app::read_hex(args[0]);
  if (!raw) {
    holocron::app::print_error("stamp", raw.error());
    return kExitFailure;
  }
  const auto parsed = holocron::tx::Transaction::parse(view_of_bytes(raw.value()));
  if (!parsed) {
    holocron::app::print_error("stamp", parsed.error());
    return kExitFailure;
  }
  const auto nonce = holocron::app::parse_u64(args[1]);
  const auto bits = holocron::app::parse_u32(args[2]);
  if (!nonce.has_value() || !bits.has_value()) {
    std::cerr << "stamp: expected a nonce and a 32-bit difficulty\n";
    return kExitUsage;
  }
  const holocron::tx::PowStamp stamp{.nonce = nonce.value(), .difficulty_bits = bits.value()};
  const auto input = holocron::tx::stamp_input(stamp, parsed.value().id());
  std::cout << holocron::core::to_hex(holocron::core::view_of(input)) << '\n';
  return kExitOk;
}

int command_directory(std::span<const std::string_view> args) {
  if (args.size() != 2) {
    std::cerr << "usage: holocrond directory <decode|hash|roundtrip> <hex|->\n";
    return kExitUsage;
  }
  const std::string_view action = args[0];
  const auto raw = holocron::app::read_hex(args[1]);
  if (!raw) {
    holocron::app::print_error("directory", raw.error());
    return kExitFailure;
  }

  if (action == "hash") {
    const auto hash = holocron::net::directory_hash(view_of_bytes(raw.value()));
    std::cout << holocron::core::to_hex(holocron::core::view_of(hash)) << '\n';
    return kExitOk;
  }

  const auto decoded = holocron::net::decode_directory(view_of_bytes(raw.value()));
  if (!decoded) {
    holocron::app::print_error("directory", decoded.error());
    return kExitFailure;
  }

  if (action == "roundtrip") {
    const auto encoded = holocron::net::encode_directory(decoded.value());
    if (!encoded) {
      holocron::app::print_error("directory roundtrip", encoded.error());
      return kExitFailure;
    }
    if (!holocron::core::bytes_equal(view_of_bytes(encoded.value()), view_of_bytes(raw.value()))) {
      std::cerr << "directory roundtrip: encoding is not canonical\n";
      return kExitFailure;
    }
    std::cout << "ok\n";
    return kExitOk;
  }

  if (action != "decode") {
    std::cerr << "usage: holocrond directory <decode|hash|roundtrip> <hex|->\n";
    return kExitUsage;
  }

  const auto& document = decoded.value();
  std::cout << "encoded-size: " << raw.value().size() << '\n'
            << "epoch: " << document.epoch << '\n'
            << "nodes: " << document.nodes.size() << '\n';
  for (std::size_t i = 0; i < document.nodes.size(); ++i) {
    const auto& node = document.nodes[i];
    std::cout << "node " << i << ":\n"
              << "  layer: " << static_cast<unsigned int>(node.layer) << '\n'
              << "  identity: "
              << holocron::core::to_hex(ByteView{node.identity.data(), node.identity.size()})
              << '\n'
              << "  mlkem-public-bytes: " << node.mlkem_public.size() << '\n'
              << "  x25519-public: "
              << holocron::core::to_hex(
                     ByteView{node.x25519_public.data(), node.x25519_public.size()})
              << '\n'
              << "  operator-id: "
              << holocron::core::to_hex(ByteView{node.operator_id.data(), node.operator_id.size()})
              << '\n'
              << "  network-id: "
              << holocron::core::to_hex(ByteView{node.network_id.data(), node.network_id.size()})
              << '\n';
  }
  return kExitOk;
}

int run(std::span<const std::string_view> args) {
  if (args.empty()) {
    print_usage(std::cerr);
    return kExitUsage;
  }
  const std::string_view command = args[0];
  const auto rest = args.subspan(1);

  if (command == "help" || command == "--help" || command == "-h") {
    print_usage(std::cout);
    return kExitOk;
  }
  if (command == "version" || command == "--version") {
    std::cout << "holocrond " << holocron::core::kSpecVersion << '\n';
    return kExitOk;
  }
  if (command == "tx") {
    return command_tx(rest);
  }
  if (command == "fee") {
    return command_fee(rest);
  }
  if (command == "base-fee") {
    return command_base_fee(rest);
  }
  if (command == "stamp") {
    return command_stamp(rest);
  }
  if (command == "directory") {
    return command_directory(rest);
  }

  std::cerr << "holocrond: unknown command '" << command << "'\n";
  print_usage(std::cerr);
  return kExitUsage;
}

}  // namespace

int main(int argc, char** argv) {
  const std::span<char*> arguments{argv, static_cast<std::size_t>(argc)};
  std::vector<std::string_view> args;
  args.reserve(arguments.size());
  for (std::size_t i = 1; i < arguments.size(); ++i) {
    args.emplace_back(arguments[i]);
  }
  return run(std::span<const std::string_view>{args});
}
