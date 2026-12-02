// Tests for blocks, consensus and the mempool (HOLO-BC-*, HOLO-TR-2/3,
// HOLO-TX-5/6). All verifiers and proof-of-work oracles are injected fakes so
// the tests are hermetic and fast.
#include "holocron/consensus/consensus.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/codec.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"
#include "holocron/proof/proof.hpp"
#include "holocron/tx/tx.hpp"
#include "support.hpp"

namespace {

namespace consensus = holocron::consensus;
namespace core = holocron::core;
namespace crypto = holocron::crypto;
namespace proof = holocron::proof;
namespace tx = holocron::tx;

using Hash = core::FixedBytes<core::kHashBytes>;

core::ByteView view(const core::Bytes& bytes) { return core::ByteView{bytes.data(), bytes.size()}; }

core::ByteView view(const Hash& hash) { return core::view_of(hash); }

Hash make_hash(std::uint64_t seed) {
  Hash out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    out.at(i) = static_cast<core::Byte>((seed + i) & 0xFFU);
  }
  return out;
}

core::Bytes make_proof(std::uint8_t seed) {
  return {core::kTxProofBytes, static_cast<core::Byte>(seed)};
}

consensus::Block make_block(const consensus::ChainState& state,
                            const consensus::BlockContext& context, std::uint64_t height,
                            std::vector<tx::Transaction> transactions = {},
                            std::vector<Hash> coinbase_leaves = {}, core::Bytes coinbase_proof = {},
                            core::Bytes block_proof = {}) {
  consensus::Block block;
  block.header.version = 1;
  block.header.height = height;
  block.header.previous = state.tip();
  block.header.directory_hash = make_hash(height + 9'000);
  block.header.timestamp = context.current_time;

  std::vector<Hash> txids;
  txids.reserve(transactions.size());
  for (const tx::Transaction& transaction : transactions) {
    txids.push_back(transaction.id());
  }
  block.header.tx_root = consensus::transaction_root(txids);
  block.header.coinbase_root = consensus::coinbase_root(coinbase_leaves);
  block.coinbase_leaves = std::move(coinbase_leaves);
  block.coinbase_proof = std::move(coinbase_proof);
  block.transactions = std::move(transactions);
  block.block_proof = std::move(block_proof);
  return block;
}

tx::PublicInputs make_inputs(std::uint64_t seed, std::uint8_t tier, const Hash& anchor) {
  tx::PublicInputs inputs;
  inputs.version = core::kTxVersion;
  inputs.anchor = anchor;
  inputs.nf1 = make_hash(seed + 1);
  inputs.nf2 = make_hash(seed + 2);
  inputs.leaf1 = make_hash(seed + 3);
  inputs.leaf2 = make_hash(seed + 4);
  inputs.tier = tier;
  return inputs;
}

tx::Transaction make_transaction(const tx::PublicInputs& inputs) {
  const core::Bytes proof = make_proof(0x5A);
  const auto built = tx::Transaction::build(inputs, view(proof));
  CHECK(built.ok());
  return built.ok() ? built.value() : tx::Transaction{};
}

tx::Transaction make_transaction(std::uint64_t seed, std::uint8_t tier, const Hash& anchor) {
  return make_transaction(make_inputs(seed, tier, anchor));
}

bool apply_empty_range(consensus::ChainState& state, const consensus::BlockContext& context,
                       std::uint64_t first, std::uint64_t last, const consensus::PowOracle& pow,
                       const proof::ProofVerifier& verifier,
                       const proof::CoinbaseVerifier& coinbase,
                       bool coinbase_leaf_per_block = false) {
  for (std::uint64_t height = first; height <= last; ++height) {
    std::vector<Hash> leaves;
    if (coinbase_leaf_per_block) {
      leaves.push_back(make_hash(height + 1'000));
    }
    const consensus::Block block = make_block(state, context, height, {}, leaves);
    const core::Status status = state.apply_block(block, context, verifier, coinbase, pow);
    CHECK(status.ok());
    if (!status) {
      return false;
    }
  }
  return true;
}

class FakePow final : public consensus::PowOracle {
 public:
  explicit FakePow(bool result = true, std::optional<core::ErrCode> error = std::nullopt)
      : result_(result), error_(error) {}

  [[nodiscard]] std::string_view name() const noexcept override { return "fake-pow"; }

  [[nodiscard]] core::Result<bool> check(core::ByteView input,
                                         std::uint32_t difficulty_bits) const override {
    ++calls_;
    last_size_ = input.size();
    last_difficulty_ = difficulty_bits;
    if (error_) {
      return core::Result<bool>::err(*error_, "fake pow failure");
    }
    return core::Result<bool>::ok(result_);
  }

  [[nodiscard]] std::size_t calls() const noexcept { return calls_; }
  [[nodiscard]] std::size_t last_size() const noexcept { return last_size_; }
  [[nodiscard]] std::uint32_t last_difficulty() const noexcept { return last_difficulty_; }

 private:
  bool result_;
  std::optional<core::ErrCode> error_;
  mutable std::size_t calls_{0};
  mutable std::size_t last_size_{0};
  mutable std::uint32_t last_difficulty_{0};
};

class FakeProofVerifier final : public proof::ProofVerifier {
 public:
  [[nodiscard]] std::string_view name() const noexcept override { return "fake-proof"; }

  [[nodiscard]] core::Status verify(const proof::Statement& statement,
                                    core::ByteView proof_bytes) const override {
    statements_.push_back(statement);
    proof_sizes_.push_back(proof_bytes.size());
    if (fail_code_) {
      return core::Status{*fail_code_, "fake proof failure"};
    }
    return core::Status::success();
  }

  void fail_with(core::ErrCode code) { fail_code_ = code; }

  [[nodiscard]] const std::vector<proof::Statement>& statements() const noexcept {
    return statements_;
  }
  [[nodiscard]] const std::vector<std::size_t>& proof_sizes() const noexcept {
    return proof_sizes_;
  }

 private:
  mutable std::vector<proof::Statement> statements_;
  mutable std::vector<std::size_t> proof_sizes_;
  std::optional<core::ErrCode> fail_code_;
};

class FakeCoinbaseVerifier final : public proof::CoinbaseVerifier {
 public:
  [[nodiscard]] std::string_view name() const noexcept override { return "fake-coinbase"; }

  [[nodiscard]] core::Status verify(std::uint64_t height, std::uint64_t subsidy,
                                    const std::vector<Hash>& leaves,
                                    core::ByteView proof_bytes) const override {
    heights_.push_back(height);
    subsidies_.push_back(subsidy);
    leaves_.push_back(leaves);
    proof_sizes_.push_back(proof_bytes.size());
    if (fail_code_) {
      return core::Status{*fail_code_, "fake coinbase failure"};
    }
    return core::Status::success();
  }

  void fail_with(core::ErrCode code) { fail_code_ = code; }

  [[nodiscard]] const std::vector<std::uint64_t>& heights() const noexcept { return heights_; }
  [[nodiscard]] const std::vector<std::uint64_t>& subsidies() const noexcept { return subsidies_; }
  [[nodiscard]] const std::vector<std::vector<Hash>>& leaves() const noexcept { return leaves_; }
  [[nodiscard]] const std::vector<std::size_t>& proof_sizes() const noexcept {
    return proof_sizes_;
  }

 private:
  mutable std::vector<std::uint64_t> heights_;
  mutable std::vector<std::uint64_t> subsidies_;
  mutable std::vector<std::vector<Hash>> leaves_;
  mutable std::vector<std::size_t> proof_sizes_;
  std::optional<core::ErrCode> fail_code_;
};

void expect_rejected(consensus::ChainState& state, const consensus::Block& block,
                     const consensus::BlockContext& context, const proof::ProofVerifier& verifier,
                     const proof::CoinbaseVerifier& coinbase, const consensus::PowOracle& pow,
                     core::ErrCode code, std::uint64_t expected_height, Hash expected_tip,
                     std::size_t expected_tree_size, std::uint64_t expected_base_fee) {
  const core::Status status = state.apply_block(block, context, verifier, coinbase, pow);
  CHECK_EQ(status.code(), code);
  CHECK_EQ(state.height(), expected_height);
  CHECK_HEX(core::to_hex(state.tip()), core::to_hex(expected_tip));
  CHECK_EQ(state.note_tree().size(), expected_tree_size);
  CHECK_EQ(state.base_fee(), expected_base_fee);
}

void test_header_encoding_and_block_id() {
  consensus::BlockHeader header;
  header.version = 0x1234;
  header.height = 0x0102030405060708ULL;
  header.previous = make_hash(1);
  header.tx_root = make_hash(11);
  header.coinbase_root = make_hash(21);
  header.directory_hash = make_hash(31);
  header.timestamp = 0x1112131415161718ULL;
  header.difficulty_bits = 0x21222324U;
  header.nonce = 0x3132333435363738ULL;

  const core::Bytes encoded = consensus::encode_header(header);
  CHECK_EQ(encoded.size(), std::size_t{286});

  core::Reader reader{view(encoded)};
  const auto version = reader.u16();
  const auto height = reader.u64();
  const auto previous = reader.take(core::kHashBytes);
  const auto tx_root = reader.take(core::kHashBytes);
  const auto coinbase_root = reader.take(core::kHashBytes);
  const auto directory_hash = reader.take(core::kHashBytes);
  const auto timestamp = reader.u64();
  const auto difficulty = reader.u32();
  const auto nonce = reader.u64();
  CHECK(version.ok() && height.ok() && previous.ok() && tx_root.ok() && coinbase_root.ok());
  CHECK(directory_hash.ok() && timestamp.ok() && difficulty.ok() && nonce.ok());
  if (!version.ok() || !height.ok() || !previous.ok() || !tx_root.ok() || !coinbase_root.ok() ||
      !directory_hash.ok() || !timestamp.ok() || !difficulty.ok() || !nonce.ok()) {
    return;
  }
  CHECK_EQ(version.value(), header.version);
  CHECK_EQ(height.value(), header.height);
  CHECK(core::bytes_equal(previous.value(), view(header.previous)));
  CHECK(core::bytes_equal(tx_root.value(), view(header.tx_root)));
  CHECK(core::bytes_equal(coinbase_root.value(), view(header.coinbase_root)));
  CHECK(core::bytes_equal(directory_hash.value(), view(header.directory_hash)));
  CHECK_EQ(timestamp.value(), header.timestamp);
  CHECK_EQ(difficulty.value(), header.difficulty_bits);
  CHECK_EQ(nonce.value(), header.nonce);
  CHECK(reader.done());

  CHECK(consensus::encode_header(header) == encoded);
  const Hash expected_id =
      crypto::sha3_512(core::Tag::Block, view(consensus::encode_header(header)));
  CHECK_HEX(core::to_hex(consensus::block_id(header)), core::to_hex(expected_id));

  const std::string base_id = core::to_hex(consensus::block_id(header));
  const auto differs = [&base_id](const consensus::BlockHeader& changed) {
    return core::to_hex(consensus::block_id(changed)) != base_id;
  };
  consensus::BlockHeader changed = header;
  changed.version = 2;
  CHECK(differs(changed));
  changed = header;
  changed.height += 1;
  CHECK(differs(changed));
  changed = header;
  changed.previous = make_hash(2);
  CHECK(differs(changed));
  changed = header;
  changed.tx_root = make_hash(12);
  CHECK(differs(changed));
  changed = header;
  changed.coinbase_root = make_hash(22);
  CHECK(differs(changed));
  changed = header;
  changed.directory_hash = make_hash(32);
  CHECK(differs(changed));
  changed = header;
  changed.timestamp += 1;
  CHECK(differs(changed));
  changed = header;
  changed.difficulty_bits += 1;
  CHECK(differs(changed));
  changed = header;
  changed.nonce += 1;
  CHECK(differs(changed));
}

void test_roots() {
  const std::vector<Hash> values{make_hash(1), make_hash(2), make_hash(3)};
  const auto expected_root = [](core::Tag tag, const std::vector<Hash>& entries) {
    core::Writer writer;
    writer.u64(entries.size());
    for (const Hash& entry : entries) {
      writer.bytes(view(entry));
    }
    return crypto::sha3_512(tag, view(writer.data()));
  };

  const Hash tx_root = consensus::transaction_root(values);
  CHECK_HEX(core::to_hex(tx_root), core::to_hex(expected_root(core::Tag::TxRoot, values)));
  CHECK(consensus::transaction_root(values) == tx_root);

  std::vector<Hash> reversed = values;
  std::reverse(reversed.begin(), reversed.end());
  CHECK(core::to_hex(consensus::transaction_root(reversed)) != core::to_hex(tx_root));

  const std::vector<Hash> empty;
  CHECK_HEX(core::to_hex(consensus::transaction_root(empty)),
            core::to_hex(expected_root(core::Tag::TxRoot, empty)));
  CHECK_HEX(core::to_hex(consensus::coinbase_root(empty)),
            core::to_hex(expected_root(core::Tag::CoinbaseRoot, empty)));

  const Hash coinbase = consensus::coinbase_root(values);
  CHECK_HEX(core::to_hex(coinbase), core::to_hex(expected_root(core::Tag::CoinbaseRoot, values)));
  CHECK(core::to_hex(coinbase) != core::to_hex(tx_root));
  CHECK(core::to_hex(consensus::transaction_root(empty)) !=
        core::to_hex(consensus::coinbase_root(empty)));
}

void test_empty_blocks_and_rejections() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 1'000'000;
  context.subsidy = 50;
  context.max_block_transactions = 5;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  const consensus::Block first = make_block(state, context, 1);
  CHECK(state.apply_block(first, context, proof_verifier, coinbase_verifier, pow).ok());
  CHECK_EQ(state.height(), std::uint64_t{1});
  CHECK_HEX(core::to_hex(state.tip()), core::to_hex(consensus::block_id(first.header)));
  CHECK_EQ(state.note_tree().size(), std::size_t{0});

  const Hash tip = state.tip();
  const std::uint64_t fee = state.base_fee();

  consensus::Block block = make_block(state, context, 2);
  block.header.version = 2;
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidVersion, 1, tip, 0, fee);

  block = make_block(state, context, 3);
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidArgument, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  block.header.previous = make_hash(999);
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidState, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  block.header.timestamp = context.current_time + context.max_timestamp_drift + 1;
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidArgument, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  block.header.tx_root = make_hash(800);
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidState, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  block.header.coinbase_root = make_hash(801);
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidState, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  const FakePow pow_false{false};
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow_false,
                  core::ErrCode::InvalidPow, 1, tip, 0, fee);

  const FakePow pow_error{true, core::ErrCode::CryptoFailure};
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow_error,
                  core::ErrCode::CryptoFailure, 1, tip, 0, fee);

  consensus::BlockContext small = context;
  small.max_block_transactions = 0;
  const tx::Transaction one = make_transaction(1, 0, make_hash(700));
  block = make_block(state, small, 2, {one});
  expect_rejected(state, block, small, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::PolicyRejection, 1, tip, 0, fee);

  block = make_block(state, context, 2);
  block.block_proof = {core::Byte{0x01}};
  expect_rejected(state, block, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::Unsupported, 1, tip, 0, fee);

  const consensus::Block second = make_block(state, context, 2);
  CHECK(state.apply_block(second, context, proof_verifier, coinbase_verifier, pow).ok());
  CHECK_EQ(state.height(), std::uint64_t{2});
  CHECK_HEX(core::to_hex(state.tip()), core::to_hex(consensus::block_id(second.header)));
}

void test_anchor_rules() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 2'000'000;
  context.subsidy = 50;
  context.max_block_transactions = 16;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  const auto missing = state.required_anchor();
  CHECK(!missing.ok());
  CHECK_EQ(missing.code(), core::ErrCode::NotFound);

  Hash root32{};
  Hash root128{};
  for (std::uint64_t height = 1; height <= 132; ++height) {
    const consensus::Block block =
        make_block(state, context, height, {}, {make_hash(height + 1'000)});
    CHECK(state.apply_block(block, context, proof_verifier, coinbase_verifier, pow).ok());
    if (height == 32) {
      root32 = state.note_tree().root();
    }
    if (height == 100) {
      const auto early = state.required_anchor();
      CHECK_EQ(early.code(), core::ErrCode::NotFound);
    }
    if (height == 128) {
      root128 = state.note_tree().root();
    }
    if (height == 131) {
      const auto next = state.required_anchor();
      CHECK(next.ok());
      CHECK_HEX(core::to_hex(next.value()), core::to_hex(root32));
    }
  }

  const auto required = state.required_anchor();
  CHECK(required.ok());
  CHECK_HEX(core::to_hex(required.value()), core::to_hex(root32));
  const auto wallet_rule = state.anchors().most_recent_eligible(133);
  CHECK(wallet_rule.ok());
  CHECK_HEX(core::to_hex(wallet_rule.value()), core::to_hex(root32));

  const tx::Transaction spend_32 = make_transaction(600, 1, root32);
  const consensus::Block at_133 = make_block(state, context, 133, {spend_32});
  CHECK(state.apply_block(at_133, context, proof_verifier, coinbase_verifier, pow).ok());
  CHECK_EQ(state.height(), std::uint64_t{133});

  const tx::Transaction fabricated = make_transaction(601, 1, make_hash(9'999));
  const consensus::Block bad_anchor = make_block(state, context, 134, {fabricated});
  const std::size_t tree_at_133 = state.note_tree().size();
  expect_rejected(state, bad_anchor, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidAnchor, 133, state.tip(), tree_at_133, state.base_fee());

  CHECK(apply_empty_range(state, context, 134, 292, pow, proof_verifier, coinbase_verifier, true));

  const tx::Transaction aged = make_transaction(602, 1, root128);
  const consensus::Block after_expiry = make_block(state, context, 293, {aged});
  expect_rejected(state, after_expiry, context, proof_verifier, coinbase_verifier, pow,
                  core::ErrCode::InvalidAnchor, 292, state.tip(), state.note_tree().size(),
                  state.base_fee());
}

void test_statement_and_verifier_failure() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 3'000'000;
  context.subsidy = 50;
  context.max_block_transactions = 16;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  CHECK(apply_empty_range(state, context, 1, 132, pow, proof_verifier, coinbase_verifier));
  const Hash anchor = state.note_tree().root();

  const tx::PublicInputs inputs = make_inputs(610, 2, anchor);
  const tx::Transaction transaction = make_transaction(inputs);
  const consensus::Block block = make_block(state, context, 133, {transaction});
  CHECK(state.apply_block(block, context, proof_verifier, coinbase_verifier, pow).ok());

  CHECK_EQ(proof_verifier.statements().size(), std::size_t{1});
  CHECK_EQ(proof_verifier.proof_sizes().size(), std::size_t{1});
  if (!proof_verifier.statements().empty()) {
    const proof::Statement& statement = proof_verifier.statements().front();
    CHECK_HEX(core::to_hex(statement.anchor), core::to_hex(anchor));
    CHECK_HEX(core::to_hex(statement.nf1), core::to_hex(inputs.nf1));
    CHECK_HEX(core::to_hex(statement.nf2), core::to_hex(inputs.nf2));
    CHECK_HEX(core::to_hex(statement.leaf1), core::to_hex(inputs.leaf1));
    CHECK_HEX(core::to_hex(statement.leaf2), core::to_hex(inputs.leaf2));
    CHECK_HEX(core::to_hex(statement.sighash), core::to_hex(tx::sighash(inputs)));
    const auto expected_fee = tx::transaction_fee(state.base_fee_for_epoch(32), inputs.tier);
    CHECK(expected_fee.ok());
    CHECK_EQ(statement.fee, expected_fee.value());
  }
  CHECK_EQ(proof_verifier.proof_sizes().front(), core::kTxProofBytes);
  CHECK_EQ(state.note_tree().size(), std::size_t{2});
  CHECK(core::bytes_equal(view(state.note_tree().leaf(0)), view(inputs.leaf1)));
  CHECK(core::bytes_equal(view(state.note_tree().leaf(1)), view(inputs.leaf2)));
  CHECK(state.is_spent(inputs.nf1));
  CHECK(state.is_spent(inputs.nf2));

  const tx::PublicInputs failing_inputs = make_inputs(620, 1, anchor);
  const tx::Transaction failing = make_transaction(failing_inputs);
  const consensus::Block failing_block = make_block(state, context, 134, {failing});
  FakeProofVerifier failing_verifier;
  failing_verifier.fail_with(core::ErrCode::InvalidProof);
  const Hash tip = state.tip();
  const std::size_t tree_size = state.note_tree().size();
  const std::uint64_t base_fee = state.base_fee();
  const core::Status status =
      state.apply_block(failing_block, context, failing_verifier, coinbase_verifier, pow);
  CHECK_EQ(status.code(), core::ErrCode::InvalidProof);
  CHECK_EQ(state.height(), std::uint64_t{133});
  CHECK_HEX(core::to_hex(state.tip()), core::to_hex(tip));
  CHECK_EQ(state.note_tree().size(), tree_size);
  CHECK_EQ(state.base_fee(), base_fee);
  CHECK(!state.is_spent(failing_inputs.nf1));
  CHECK(!state.is_spent(failing_inputs.nf2));
}

void test_nullifier_rejections() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 4'000'000;
  context.max_block_transactions = 16;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  CHECK(apply_empty_range(state, context, 1, 132, pow, proof_verifier, coinbase_verifier));
  const Hash anchor = state.note_tree().root();

  const tx::PublicInputs first = make_inputs(700, 0, anchor);
  tx::PublicInputs duplicate_inputs = make_inputs(710, 0, anchor);
  duplicate_inputs.nf1 = first.nf1;

  const tx::Transaction tx_first = make_transaction(first);
  const tx::Transaction tx_duplicate = make_transaction(duplicate_inputs);
  const consensus::Block duplicate_block =
      make_block(state, context, 133, {tx_first, tx_duplicate});
  const core::Status duplicate =
      state.apply_block(duplicate_block, context, proof_verifier, coinbase_verifier, pow);
  CHECK_EQ(duplicate.code(), core::ErrCode::Duplicate);
  CHECK_EQ(state.height(), std::uint64_t{132});
  CHECK_EQ(state.note_tree().size(), std::size_t{0});
  CHECK(!state.is_spent(first.nf1));
  CHECK(!state.is_spent(first.nf2));

  const consensus::Block spend_block = make_block(state, context, 133, {tx_first});
  CHECK(state.apply_block(spend_block, context, proof_verifier, coinbase_verifier, pow).ok());
  CHECK_EQ(state.height(), std::uint64_t{133});
  CHECK_EQ(state.note_tree().size(), std::size_t{2});
  CHECK(state.is_spent(first.nf1));
  CHECK(state.is_spent(first.nf2));

  const tx::PublicInputs respend_inputs = make_inputs(720, 0, anchor);
  tx::PublicInputs changed = respend_inputs;
  changed.nf1 = first.nf2;
  const tx::Transaction respend = make_transaction(changed);
  const consensus::Block respend_block = make_block(state, context, 134, {respend});
  const core::Status already_spent =
      state.apply_block(respend_block, context, proof_verifier, coinbase_verifier, pow);
  CHECK_EQ(already_spent.code(), core::ErrCode::AlreadySpent);
  CHECK_EQ(state.height(), std::uint64_t{133});
  CHECK_EQ(state.note_tree().size(), std::size_t{2});
  CHECK(!state.is_spent(changed.nf2));
}

void test_fees_and_coinbase_amount() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 5'000'000;
  context.subsidy = 10'000;
  context.max_block_transactions = 16;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  CHECK(apply_empty_range(state, context, 1, 132, pow, proof_verifier, coinbase_verifier));
  const Hash anchor = state.note_tree().root();

  std::vector<tx::Transaction> transactions;
  std::vector<tx::PublicInputs> inputs;
  const std::vector<std::uint8_t> tiers{0, 1, 2, 3};
  for (std::size_t i = 0; i < tiers.size(); ++i) {
    const tx::PublicInputs item = make_inputs(800 + (i * 10), tiers.at(i), anchor);
    inputs.push_back(item);
    transactions.push_back(make_transaction(item));
  }

  const consensus::Block block = make_block(state, context, 133, transactions);
  const FakeCoinbaseVerifier final_coinbase;
  CHECK(state.apply_block(block, context, proof_verifier, final_coinbase, pow).ok());

  const std::uint64_t base_fee = state.base_fee_for_epoch(32);
  std::uint64_t expected_tips = 0;
  CHECK_EQ(proof_verifier.statements().size(), tiers.size());
  for (std::size_t i = 0; i < tiers.size(); ++i) {
    const auto tip = tx::tip_units(tiers.at(i));
    CHECK(tip.ok());
    const auto expected_fee = tx::transaction_fee(base_fee, tiers.at(i));
    CHECK(expected_fee.ok());
    if (i < proof_verifier.statements().size()) {
      CHECK_EQ(proof_verifier.statements().at(i).fee, expected_fee.value());
    }
    expected_tips += tip.value();
  }

  CHECK_EQ(final_coinbase.subsidies().size(), std::size_t{1});
  CHECK_EQ(final_coinbase.heights().front(), std::uint64_t{133});
  CHECK_EQ(final_coinbase.subsidies().front(), context.subsidy + expected_tips);
  CHECK_EQ(state.note_tree().size(), tiers.size() * 2);
}

void test_coinbase_maturity() {
  consensus::ChainState state;
  consensus::BlockContext context;
  context.current_time = 6'000'000;
  context.max_block_transactions = 16;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  const Hash cb1 = make_hash(10'001);
  const Hash cb2 = make_hash(10'002);
  const Hash cb3 = make_hash(10'003);
  const Hash cb4 = make_hash(10'004);
  Hash root32{};

  for (std::uint64_t height = 1; height <= 103; ++height) {
    std::vector<Hash> leaves;
    if (height == 1) {
      leaves.push_back(cb1);
    } else if (height == 2) {
      leaves.push_back(cb2);
    } else if (height == 3) {
      leaves.push_back(cb3);
    } else if (height == 50) {
      leaves.push_back(cb4);
    }
    const consensus::Block block = make_block(state, context, height, {}, leaves);
    CHECK(state.apply_block(block, context, proof_verifier, coinbase_verifier, pow).ok());
    if (height == 32) {
      root32 = state.note_tree().root();
    }
    if (height == 100) {
      CHECK_EQ(state.note_tree().size(), std::size_t{0});
    }
    if (height == 101) {
      CHECK_EQ(state.note_tree().size(), std::size_t{1});
      CHECK(core::bytes_equal(view(state.note_tree().leaf(0)), view(cb1)));
    }
    if (height == 103) {
      CHECK_EQ(state.note_tree().size(), std::size_t{3});
      CHECK(core::bytes_equal(view(state.note_tree().leaf(0)), view(cb1)));
      CHECK(core::bytes_equal(view(state.note_tree().leaf(1)), view(cb2)));
      CHECK(core::bytes_equal(view(state.note_tree().leaf(2)), view(cb3)));
    }
  }

  CHECK(apply_empty_range(state, context, 104, 132, pow, proof_verifier, coinbase_verifier));
  const tx::PublicInputs inputs = make_inputs(900, 1, root32);
  const tx::Transaction transaction = make_transaction(inputs);
  const consensus::Block with_tx = make_block(state, context, 133, {transaction});
  CHECK(state.apply_block(with_tx, context, proof_verifier, coinbase_verifier, pow).ok());
  CHECK_EQ(state.note_tree().size(), std::size_t{5});
  CHECK(core::bytes_equal(view(state.note_tree().leaf(3)), view(inputs.leaf1)));
  CHECK(core::bytes_equal(view(state.note_tree().leaf(4)), view(inputs.leaf2)));

  CHECK(apply_empty_range(state, context, 134, 149, pow, proof_verifier, coinbase_verifier));
  CHECK_EQ(state.note_tree().size(), std::size_t{5});
  CHECK(apply_empty_range(state, context, 150, 150, pow, proof_verifier, coinbase_verifier));
  CHECK_EQ(state.note_tree().size(), std::size_t{6});
  CHECK(core::bytes_equal(view(state.note_tree().leaf(5)), view(cb4)));
}

void test_base_fee_epochs() {
  tx::FeePolicy policy;
  policy.floor = 4'000;
  policy.max_change_bps = core::kBaseFeeChangeBps;
  consensus::ChainState state{policy};
  consensus::BlockContext context;
  context.current_time = 7'000'000;
  context.max_block_transactions = 1;
  const FakePow pow;
  const FakeProofVerifier proof_verifier;
  const FakeCoinbaseVerifier coinbase_verifier;

  CHECK_EQ(state.base_fee(), std::uint64_t{4'000});
  CHECK_EQ(state.base_fee_for_epoch(0), std::uint64_t{4'000});
  CHECK_EQ(state.base_fee_for_epoch(1), std::uint64_t{4'000});

  const std::uint64_t capacity = core::kTxBytes * core::kAnchorEpochBlocks;
  const std::uint64_t proof_bytes = 100'000;
  std::uint64_t fee32 = 0;
  std::uint64_t fee64 = 0;

  for (std::uint64_t height = 1; height <= 64; ++height) {
    consensus::Block block = make_block(state, context, height);
    block.coinbase_proof = core::Bytes(proof_bytes, core::Byte{0x5A});
    CHECK(state.apply_block(block, context, proof_verifier, coinbase_verifier, pow).ok());
    if (height == 31) {
      CHECK_EQ(state.base_fee(), std::uint64_t{4'000});
    }
    if (height == 32) {
      const auto expected = tx::next_base_fee(4'000, 31 * proof_bytes, capacity, policy);
      CHECK(expected.ok());
      fee32 = expected.value();
      CHECK_EQ(state.base_fee(), fee32);
      CHECK_EQ(state.base_fee_for_epoch(32), fee32);
    }
    if (height == 64) {
      const auto expected = tx::next_base_fee(fee32, 32 * proof_bytes, capacity, policy);
      CHECK(expected.ok());
      fee64 = expected.value();
      CHECK_EQ(state.base_fee(), fee64);
      CHECK_EQ(state.base_fee_for_epoch(32), fee32);
      CHECK_EQ(state.base_fee_for_epoch(64), fee64);
    }
  }

  CHECK_EQ(state.base_fee_for_epoch(31), std::uint64_t{4'000});
  CHECK_EQ(state.base_fee_for_epoch(65), fee64);
}

void test_mempool() {
  const std::uint32_t min_difficulty = 8;
  tx::PowStamp stamp;
  stamp.nonce = 1;
  stamp.difficulty_bits = min_difficulty;

  const tx::Transaction tier0 = make_transaction(1'000, 0, make_hash(20'000));
  const tx::Transaction tier1 = make_transaction(1'010, 1, make_hash(20'001));
  const tx::Transaction tier2 = make_transaction(1'020, 2, make_hash(20'002));

  const FakePow oracle;
  consensus::Mempool capacity_pool{std::size_t{2}};
  CHECK(capacity_pool.add(tier0, stamp, oracle, min_difficulty).ok());
  CHECK_EQ(oracle.calls(), std::size_t{1});
  CHECK_EQ(oracle.last_size(), core::kHashBytes);
  CHECK_EQ(oracle.last_difficulty(), min_difficulty);

  tx::PowStamp duplicate_stamp = stamp;
  duplicate_stamp.nonce = 2;
  CHECK_EQ(capacity_pool.add(tier0, duplicate_stamp, oracle, min_difficulty).code(),
           core::ErrCode::Duplicate);
  CHECK_EQ(capacity_pool.size(), std::size_t{1});

  const FakePow untouched_oracle;
  tx::PowStamp low_stamp = stamp;
  low_stamp.difficulty_bits = min_difficulty - 1;
  consensus::Mempool low_pool{std::size_t{2}};
  CHECK_EQ(low_pool.add(tier1, low_stamp, untouched_oracle, min_difficulty).code(),
           core::ErrCode::InvalidPow);
  CHECK_EQ(untouched_oracle.calls(), std::size_t{0});

  const FakePow false_oracle{false};
  consensus::Mempool false_pool{std::size_t{2}};
  CHECK_EQ(false_pool.add(tier1, stamp, false_oracle, min_difficulty).code(),
           core::ErrCode::InvalidPow);

  const FakePow error_oracle{true, core::ErrCode::CryptoFailure};
  consensus::Mempool error_pool{std::size_t{2}};
  CHECK_EQ(error_pool.add(tier1, stamp, error_oracle, min_difficulty).code(),
           core::ErrCode::CryptoFailure);

  const FakePow cheap_oracle;
  consensus::Mempool cheap_pool{std::size_t{2}};
  const tx::Transaction invalid;
  CHECK_EQ(cheap_pool.add(invalid, stamp, cheap_oracle, min_difficulty).code(),
           core::ErrCode::InvalidNullifier);

  CHECK(capacity_pool.add(tier1, stamp, oracle, min_difficulty).ok());
  CHECK_EQ(capacity_pool.size(), std::size_t{2});
  CHECK(capacity_pool.add(tier2, stamp, oracle, min_difficulty).ok());
  CHECK_EQ(capacity_pool.size(), std::size_t{2});
  CHECK(!capacity_pool.contains(tier0.id()));
  CHECK(capacity_pool.contains(tier1.id()));
  CHECK(capacity_pool.contains(tier2.id()));

  const tx::Transaction equal_tier = make_transaction(1'030, 1, make_hash(20'003));
  CHECK_EQ(capacity_pool.add(equal_tier, stamp, oracle, min_difficulty).code(),
           core::ErrCode::PolicyRejection);
  const tx::Transaction lower_tier = make_transaction(1'040, 0, make_hash(20'004));
  CHECK_EQ(capacity_pool.add(lower_tier, stamp, oracle, min_difficulty).code(),
           core::ErrCode::PolicyRejection);
  const tx::Transaction tier3 = make_transaction(1'050, 3, make_hash(20'005));
  CHECK(capacity_pool.add(tier3, stamp, oracle, min_difficulty).ok());
  CHECK(!capacity_pool.contains(tier1.id()));
  CHECK(capacity_pool.contains(tier2.id()));
  CHECK(capacity_pool.contains(tier3.id()));

  const tx::Transaction ranked0 = make_transaction(1'100, 0, make_hash(21'000));
  const tx::Transaction ranked1 = make_transaction(1'110, 1, make_hash(21'001));
  const tx::Transaction ranked2a = make_transaction(1'120, 2, make_hash(21'002));
  const tx::Transaction ranked2b = make_transaction(1'130, 2, make_hash(21'003));
  consensus::Mempool ranked_pool{std::size_t{4}};
  CHECK(ranked_pool.add(ranked0, stamp, oracle, min_difficulty).ok());
  CHECK(ranked_pool.add(ranked1, stamp, oracle, min_difficulty).ok());
  CHECK(ranked_pool.add(ranked2a, stamp, oracle, min_difficulty).ok());
  CHECK(ranked_pool.add(ranked2b, stamp, oracle, min_difficulty).ok());

  std::vector<Hash> expected{ranked2a.id(), ranked2b.id()};
  std::sort(expected.begin(), expected.end());
  expected.push_back(ranked1.id());
  expected.push_back(ranked0.id());
  CHECK(ranked_pool.order() == expected);

  ranked_pool.remove(ranked2a.id());
  CHECK(!ranked_pool.contains(ranked2a.id()));
  CHECK_EQ(ranked_pool.size(), std::size_t{3});
}

}  // namespace

int main() {
  test_header_encoding_and_block_id();
  test_roots();
  test_empty_blocks_and_rejections();
  test_anchor_rules();
  test_statement_and_verifier_failure();
  test_nullifier_rejections();
  test_fees_and_coinbase_amount();
  test_coinbase_maturity();
  test_base_fee_epochs();
  test_mempool();
  return holocron::test::finish();
}
