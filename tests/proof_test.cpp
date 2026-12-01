// Tests for the transaction proof plumbing (HOLO-PF-1, HOLO-PF-4, HOLO-PF-5).
// The STARK itself is blocked by the spec's open issue on arithmetizing
// SHA3-512/KMAC256 in-circuit, so these cover the statement, transcript,
// Merkle node and fixed-length padding interfaces.
#include "holocron/proof/proof.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/tags.hpp"
#include "holocron/crypto/crypto.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace crypto = holocron::crypto;
namespace proof = holocron::proof;

using Hash = core::FixedBytes<core::kHashBytes>;

core::ByteView view(const core::Bytes& bytes) { return core::ByteView{bytes.data(), bytes.size()}; }

core::ByteView view(const Hash& hash) { return core::view_of(hash); }

bool hash_equal(const Hash& a, const Hash& b) { return core::bytes_equal(view(a), view(b)); }

Hash make_hash(std::uint8_t seed) {
  Hash out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    const std::size_t value = (static_cast<std::size_t>(seed) + i) & 0xFFU;
    out.at(i) = static_cast<core::Byte>(value);
  }
  return out;
}

proof::Statement make_statement() {
  proof::Statement statement;
  statement.anchor = make_hash(1);
  statement.nf1 = make_hash(11);
  statement.nf2 = make_hash(21);
  statement.leaf1 = make_hash(31);
  statement.leaf2 = make_hash(41);
  statement.sighash = make_hash(51);
  statement.fee = 0x0102030405060708ULL;
  return statement;
}

// HOLO-PF-1.
void test_statement_codec() {
  const proof::Statement statement = make_statement();
  const core::Bytes encoded = statement.encode();
  CHECK_EQ(encoded.size(), std::size_t{392});

  // Encoding is deterministic.
  CHECK_EQ(statement.encode(), encoded);

  // The fee is the tail of the encoding, little-endian.
  for (std::size_t i = 0; i < 8; ++i) {
    const auto expected_byte =
        static_cast<core::Byte>((statement.fee >> (8 * i)) & static_cast<std::uint64_t>(0xFFU));
    CHECK_EQ(encoded.at((6 * core::kHashBytes) + i), expected_byte);
  }

  const auto decoded = proof::Statement::decode(view(encoded));
  CHECK(decoded.ok());
  if (!decoded) {
    return;
  }
  CHECK(hash_equal(decoded.value().anchor, statement.anchor));
  CHECK(hash_equal(decoded.value().nf1, statement.nf1));
  CHECK(hash_equal(decoded.value().nf2, statement.nf2));
  CHECK(hash_equal(decoded.value().leaf1, statement.leaf1));
  CHECK(hash_equal(decoded.value().leaf2, statement.leaf2));
  CHECK(hash_equal(decoded.value().sighash, statement.sighash));
  CHECK_EQ(decoded.value().fee, statement.fee);
  CHECK_EQ(decoded.value().encode(), encoded);

  core::Bytes truncated = encoded;
  truncated.pop_back();
  CHECK_EQ(truncated.size(), std::size_t{391});
  CHECK_EQ(proof::Statement::decode(view(truncated)).error().code, core::ErrCode::InvalidSize);

  core::Bytes trailing = encoded;
  trailing.push_back(core::Byte{0});
  CHECK_EQ(trailing.size(), std::size_t{393});
  CHECK_EQ(proof::Statement::decode(view(trailing)).error().code, core::ErrCode::InvalidSize);

  CHECK_EQ(proof::Statement::decode(core::ByteView{}).error().code, core::ErrCode::InvalidSize);
}

// HOLO-PF-5.
void test_pad() {
  core::Bytes payload;
  for (std::uint8_t i = 0; i < 16; ++i) {
    payload.push_back(static_cast<core::Byte>(static_cast<std::uint8_t>(i + 1)));
  }

  const auto padded = proof::pad(view(payload));
  CHECK(padded.ok());
  if (!padded) {
    return;
  }
  const core::Bytes& bytes = padded.value().bytes;
  CHECK_EQ(bytes.size(), core::kTxProofBytes);

  std::uint32_t declared = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    declared |= static_cast<std::uint32_t>(bytes.at(i)) << (8 * i);
  }
  CHECK_EQ(declared, static_cast<std::uint32_t>(payload.size()));

  for (std::size_t i = 0; i < payload.size(); ++i) {
    CHECK_EQ(bytes.at(4 + i), payload.at(i));
  }
  for (std::size_t i = 4 + payload.size(); i < bytes.size(); ++i) {
    CHECK_EQ(bytes.at(i), core::Byte{0});
  }

  // An empty payload still produces a full-length blob with a zero length.
  const auto empty = proof::pad(core::ByteView{});
  CHECK(empty.ok());
  if (empty) {
    CHECK_EQ(empty.value().bytes.size(), core::kTxProofBytes);
    std::uint32_t empty_length = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      empty_length |= static_cast<std::uint32_t>(empty.value().bytes.at(i)) << (8 * i);
    }
    CHECK_EQ(empty_length, std::uint32_t{0});
    CHECK_EQ(empty.value().bytes.at(4), core::Byte{0});
    CHECK_EQ(empty.value().bytes.at(core::kTxProofBytes - 1), core::Byte{0});
  }

  // The largest payload that fits leaves no padding.
  const core::Bytes maximum(core::kTxProofBytes - 4, core::Byte{0xA5});
  const auto max_padded = proof::pad(view(maximum));
  CHECK(max_padded.ok());
  if (max_padded) {
    CHECK_EQ(max_padded.value().bytes.size(), core::kTxProofBytes);
    CHECK_EQ(max_padded.value().bytes.at(3), core::Byte{0x00});
    CHECK_EQ(max_padded.value().bytes.at(core::kTxProofBytes - 1), core::Byte{0xA5});
  }

  // One byte more does not fit and is rejected, never truncated.
  const core::Bytes oversized(core::kTxProofBytes - 3, core::Byte{0});
  CHECK_EQ(proof::pad(view(oversized)).error().code, core::ErrCode::OutOfRange);
  const core::Bytes beyond(core::kTxProofBytes + 1, core::Byte{0});
  CHECK_EQ(proof::pad(view(beyond)).error().code, core::ErrCode::OutOfRange);

  // check_padded_size accepts exactly kTxProofBytes and nothing else.
  CHECK(proof::check_padded_size(view(bytes)).ok());
  const core::Bytes exact(core::kTxProofBytes, core::Byte{0});
  CHECK(proof::check_padded_size(view(exact)).ok());
  const core::Bytes short_proof(core::kTxProofBytes - 1, core::Byte{0});
  CHECK_EQ(proof::check_padded_size(view(short_proof)).code(), core::ErrCode::InvalidSize);
  const core::Bytes long_proof(core::kTxProofBytes + 1, core::Byte{0});
  CHECK_EQ(proof::check_padded_size(view(long_proof)).code(), core::ErrCode::InvalidSize);
  CHECK_EQ(proof::check_padded_size(core::ByteView{}).code(), core::ErrCode::InvalidSize);
}

// HOLO-PF-1: the initial transcript binds the statement and its sighash.
void test_transcript_initial() {
  const proof::Statement statement = make_statement();
  const Hash base = proof::transcript_initial(statement);
  CHECK(hash_equal(base, proof::transcript_initial(statement)));

  const core::Bytes encoded = statement.encode();
  const Hash expected =
      crypto::sha3_512(core::Tag::Sighash, core::ByteView{encoded.data(), encoded.size()});
  CHECK(hash_equal(base, expected));

  auto changed = statement;
  changed.anchor = make_hash(200);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.nf1 = make_hash(201);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.nf2 = make_hash(202);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.leaf1 = make_hash(203);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.leaf2 = make_hash(204);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.sighash = make_hash(205);
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));

  changed = statement;
  changed.fee = statement.fee + 1;
  CHECK(!hash_equal(base, proof::transcript_initial(changed)));
}

// HOLO-PF-4.
void test_merkle_node() {
  const Hash left = make_hash(11);
  const Hash right = make_hash(12);
  const Hash base = proof::merkle_node(view(left), view(right));

  CHECK(hash_equal(base, proof::merkle_node(view(left), view(right))));
  CHECK(!hash_equal(base, proof::merkle_node(view(right), view(left))));

  CHECK(!hash_equal(base, proof::merkle_node(view(make_hash(13)), view(right))));
  CHECK(!hash_equal(base, proof::merkle_node(view(left), view(make_hash(14)))));

  const Hash expected = crypto::sha3_512(core::Tag::Node, {view(left), view(right)});
  CHECK(hash_equal(base, expected));

  // Child spans are hashed as given; no 64-byte input is required.
  const core::Bytes small_left{core::Byte{1}, core::Byte{2}, core::Byte{3}};
  const core::Bytes small_right{core::Byte{4}, core::Byte{5}};
  const Hash small = proof::merkle_node(view(small_left), view(small_right));
  CHECK(hash_equal(small, proof::merkle_node(view(small_left), view(small_right))));
  CHECK(!hash_equal(small, proof::merkle_node(view(small_right), view(small_left))));
  CHECK(
      hash_equal(small, crypto::sha3_512(core::Tag::Node, {view(small_left), view(small_right)})));

  CHECK(!hash_equal(small, proof::merkle_node(view(small_left), view(right))));
  CHECK(!hash_equal(small, proof::merkle_node(view(left), view(small_right))));

  const Hash empty = proof::merkle_node(core::ByteView{}, core::ByteView{});
  CHECK(hash_equal(empty, proof::merkle_node(core::ByteView{}, core::ByteView{})));
  CHECK(hash_equal(empty, crypto::sha3_512(core::Tag::Node, {core::ByteView{}, core::ByteView{}})));
}

}  // namespace

// NOLINTNEXTLINE(bugprone-exception-escape)
int main() {
  test_statement_codec();
  test_pad();
  test_transcript_initial();
  test_merkle_node();
  return holocron::test::finish();
}
