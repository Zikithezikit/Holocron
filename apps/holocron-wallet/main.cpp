// Wallet process (spec: Wallet requirements). Handles public wallet state and
// backup inspection. Secret material is decoded but never printed.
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
#include "holocron/wallet/wallet.hpp"

namespace {

using holocron::app::kExitFailure;
using holocron::app::kExitOk;
using holocron::app::kExitUsage;
using holocron::core::ByteView;

void print_usage(std::ostream& out) {
  out << "holocron-wallet " << holocron::core::kSpecVersion << "\n"
      << "\n"
      << "Commands:\n"
      << "  help\n"
      << "  version\n"
      << "  backup inspect <hex|->            Decode a backup and print public metadata.\n"
      << "  release <now> <window> <random-hex|->\n"
      << "                                    Pick a uniform release time in the window.\n"
      << "  split <value> <denomination,...>  Split a value into standard denominations.\n"
      << "\n"
      << "Backup inspection does not print the master secret, delivery seed or note\n"
      << "openings. A hex argument of '-' reads one line from standard input.\n";
}

[[nodiscard]] ByteView view_of_bytes(const holocron::core::Bytes& bytes) noexcept {
  return ByteView{bytes.data(), bytes.size()};
}

int command_backup(std::span<const std::string_view> args) {
  if (args.size() != 2 || args[0] != "inspect") {
    std::cerr << "usage: holocron-wallet backup inspect <hex|->\n";
    return kExitUsage;
  }
  const auto raw = holocron::app::read_hex(args[1]);
  if (!raw) {
    holocron::app::print_error("backup", raw.error());
    return kExitFailure;
  }
  const auto decoded = holocron::wallet::decode_backup(view_of_bytes(raw.value()));
  if (!decoded) {
    holocron::app::print_error("backup", decoded.error());
    return kExitFailure;
  }

  const auto& backup = decoded.value();
  std::cout << "encoded-size: " << raw.value().size() << '\n'
            << "version: " << backup.version << '\n'
            << "delivery-epoch: " << backup.delivery_epoch << '\n'
            << "master-secret-bytes: " << backup.master_secret.size() << '\n'
            << "delivery-seed-bytes: " << backup.delivery_seed.size() << '\n'
            << "received-notes: " << backup.received_notes.size() << '\n';
  for (std::size_t i = 0; i < backup.received_notes.size(); ++i) {
    const auto& record = backup.received_notes[i];
    std::cout << "note " << i << ":\n"
              << "  height: " << record.height << '\n'
              << "  spent: " << (record.spent ? "yes" : "no") << '\n'
              << "  value: " << record.note.value << '\n'
              << "  leaf: " << holocron::core::to_hex(holocron::core::view_of(record.leaf)) << '\n';
  }
  std::cout << "pending-intents: " << backup.pending_intents.size() << '\n';
  for (std::size_t i = 0; i < backup.pending_intents.size(); ++i) {
    const auto& intent = backup.pending_intents[i];
    std::cout << "intent " << i << ":\n"
              << "  state: " << holocron::wallet::intent_state_name(intent.state) << '\n'
              << "  value: " << intent.value << '\n'
              << "  created-at: " << intent.created_at << '\n'
              << "  release-at: " << intent.release_at << '\n'
              << "  release-deadline: " << intent.release_deadline << '\n'
              << "  recipient: "
              << holocron::core::to_hex(holocron::core::view_of(intent.recipient.record_hash))
              << '\n';
  }
  return kExitOk;
}

int command_release(std::span<const std::string_view> args) {
  if (args.size() != 3) {
    std::cerr << "usage: holocron-wallet release <now> <window> <random-hex|->\n";
    return kExitUsage;
  }
  const auto now = holocron::app::parse_u64(args[0]);
  const auto window = holocron::app::parse_u64(args[1]);
  if (!now.has_value() || !window.has_value()) {
    std::cerr << "release: expected two unsigned integers\n";
    return kExitUsage;
  }
  const auto randomness = holocron::app::read_hex(args[2]);
  if (!randomness) {
    holocron::app::print_error("release", randomness.error());
    return kExitFailure;
  }
  const auto release_at = holocron::wallet::schedule_release_time(
      now.value(), window.value(), view_of_bytes(randomness.value()));
  if (!release_at) {
    holocron::app::print_error("release", release_at.error());
    return kExitFailure;
  }
  std::cout << "release-at: " << release_at.value() << '\n'
            << "offset: " << (release_at.value() - now.value()) << '\n';
  return kExitOk;
}

int command_split(std::span<const std::string_view> args) {
  if (args.size() != 2) {
    std::cerr << "usage: holocron-wallet split <value> <denomination,...>\n";
    return kExitUsage;
  }
  const auto value = holocron::app::parse_u64(args[0]);
  if (!value.has_value()) {
    std::cerr << "split: value must be an unsigned integer\n";
    return kExitUsage;
  }
  const auto denominations = holocron::app::parse_u64_list(args[1]);
  if (!denominations) {
    holocron::app::print_error("split", denominations.error());
    return kExitFailure;
  }
  const auto parts = holocron::wallet::split_payment(value.value(), denominations.value());
  if (!parts) {
    holocron::app::print_error("split", parts.error());
    return kExitFailure;
  }
  std::cout << "parts: " << parts.value().size() << '\n';
  for (const std::uint64_t part : parts.value()) {
    std::cout << part << '\n';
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
    std::cout << "holocron-wallet " << holocron::core::kSpecVersion << '\n';
    return kExitOk;
  }
  if (command == "backup") {
    return command_backup(rest);
  }
  if (command == "release") {
    return command_release(rest);
  }
  if (command == "split") {
    return command_split(rest);
  }

  std::cerr << "holocron-wallet: unknown command '" << command << "'\n";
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
