#include "holocron/note/note.hpp"

#include <cstddef>
#include <cstdint>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "support.hpp"

namespace {

namespace core = holocron::core;
namespace note = holocron::note;
using core::Byte;
using core::ByteView;
using core::FixedBytes;

template <std::size_t N>
[[nodiscard]] FixedBytes<N> patterned(std::uint8_t offset) {
  FixedBytes<N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = static_cast<Byte>((i * 31U + static_cast<std::size_t>(offset)) & 0xFFU);
  }
  return out;
}

template <std::size_t N>
[[nodiscard]] bool bit_set(const FixedBytes<N>& bytes, std::size_t bit) {
  const auto shift = static_cast<unsigned int>(bit % 8);
  return ((std::to_integer<unsigned int>(bytes[bit / 8]) >> shift) & 1U) != 0U;
}

template <std::size_t N>
void put_bit(FixedBytes<N>& bytes, std::size_t bit) {
  bytes[bit / 8] |= static_cast<Byte>(1U << (bit % 8));
}

template <std::size_t N>
[[nodiscard]] bool same(const FixedBytes<N>& a, const FixedBytes<N>& b) {
  return core::bytes_equal(core::view_of(a), core::view_of(b));
}

[[nodiscard]] note::Note make_note(std::uint8_t offset) {
  note::Note n;
  n.value = 1'234'567'890ULL;
  n.owner_tag = patterned<core::kOwnerTagBytes>(offset);
  n.rho = patterned<core::kRhoBytes>(static_cast<std::uint8_t>(offset + 1));
  n.memo = patterned<core::kMemoBytes>(static_cast<std::uint8_t>(offset + 2));
  return n;
}

[[nodiscard]] note::Opening deterministic_opening(std::uint8_t offset) {
  note::Opening opening{};
  const auto toeplitz = patterned<note::kToeplitzBytes>(offset);
  for (std::size_t i = 0; i < note::kToeplitzBytes; ++i) {
    opening.seed[i] = toeplitz[i];
  }
  opening.x = patterned<core::kCommitmentOpeningBytes>(static_cast<std::uint8_t>(offset + 1));
  return opening;
}

[[nodiscard]] FixedBytes<core::kNoteMessageBytes> message_of(const note::Note& n) {
  FixedBytes<core::kNoteMessageBytes> message{};
  for (std::size_t i = 0; i < core::kNoteValueBytes; ++i) {
    message[i] = static_cast<Byte>((n.value >> (8U * static_cast<unsigned int>(i))) & 0xFFU);
  }
  for (std::size_t i = 0; i < core::kOwnerTagBytes; ++i) {
    message[note::kOwnerTagOffset + i] = n.owner_tag[i];
  }
  for (std::size_t i = 0; i < core::kRhoBytes; ++i) {
    message[note::kRhoOffset + i] = n.rho[i];
  }
  return message;
}

void test_toeplitz_packing() {
  // HOLO-NC-1. One matrix bit selects one x bit at T[i][j] = t[2047 + i - j].
  constexpr std::size_t kRow = 7;
  constexpr std::size_t kColumn = 11;
  constexpr std::size_t kBit = core::kToeplitzCols - 1 + kRow - kColumn;

  FixedBytes<note::kToeplitzBytes> toeplitz{};
  FixedBytes<core::kCommitmentOpeningBytes> x{};
  put_bit(toeplitz, kBit);
  put_bit(x, kColumn);

  const auto product = note::toeplitz_multiply(core::view_of(toeplitz), core::view_of(x));
  CHECK(bit_set(product, kRow));
  std::size_t count = 0;
  for (std::size_t i = 0; i < core::kToeplitzRows; ++i) {
    if (bit_set(product, i)) {
      ++count;
    }
  }
  CHECK_EQ(count, 1U);

  const FixedBytes<note::kToeplitzBytes> zero_matrix{};
  const auto zero_product = note::toeplitz_multiply(core::view_of(zero_matrix), core::view_of(x));
  for (std::size_t i = 0; i < core::kToeplitzRows; ++i) {
    CHECK(!bit_set(zero_product, i));
  }
}

void test_commitment_construction() {
  // HOLO-NC-1. b = m xor T*x, c = H512(tag("cm") || x), leaf binds s and c.
  const note::Note n = make_note(1);
  const note::Opening opening = deterministic_opening(9);
  const auto commitment = note::open_note(n, opening);
  CHECK(commitment.ok());
  CHECK(core::bytes_equal(core::view_of(commitment.value().seed).first(note::kToeplitzBytes),
                          core::view_of(opening.seed).first(note::kToeplitzBytes)));

  const auto product = note::toeplitz_multiply(
      core::view_of(opening.seed).first(note::kToeplitzBytes), core::view_of(opening.x));
  const auto message = message_of(n);
  for (std::size_t i = 0; i < core::kNoteMessageBytes; ++i) {
    CHECK_EQ(std::to_integer<unsigned int>(commitment.value().seed[note::kToeplitzBOffset + i]),
             std::to_integer<unsigned int>(message[i] ^ product[i]));
  }

  const auto expected_c = note::commitment_hash(opening);
  const auto expected_leaf = note::commitment_leaf(commitment.value().seed, expected_c);
  CHECK(same(commitment.value().c, expected_c));
  CHECK(same(commitment.value().leaf, expected_leaf));

  note::Opening opened = opening;
  opened.seed = commitment.value().seed;
  CHECK(note::verify_opening(n, opened, commitment.value()).ok());
}

void test_fresh_commitment() {
  // HOLO-NC-2.
  const note::Note n = make_note(3);
  const auto fresh = note::fresh_opening();
  CHECK(fresh.ok());
  for (std::size_t i = note::kToeplitzBOffset; i < core::kCommitmentSeedBytes; ++i) {
    CHECK_EQ(std::to_integer<unsigned int>(fresh.value().seed[i]), 0U);
  }
  const auto other = note::fresh_opening();
  CHECK(other.ok());
  CHECK(!same(fresh.value().seed, other.value().seed));

  const auto committed = note::commit_note(n);
  CHECK(committed.ok());
  CHECK(note::verify_opening(n, committed.value().second, committed.value().first).ok());
  CHECK(same(committed.value().first.seed, committed.value().second.seed));
}

void test_tamper_rejection() {
  const note::Note n = make_note(4);
  const note::Opening base_opening = deterministic_opening(12);
  const auto commitment = note::open_note(n, base_opening);
  CHECK(commitment.ok());

  note::Opening opening = base_opening;
  opening.seed = commitment.value().seed;
  CHECK(note::verify_opening(n, opening, commitment.value()).ok());

  note::Note value_tampered = n;
  value_tampered.value ^= 1ULL;
  CHECK(!note::verify_opening(value_tampered, opening, commitment.value()).ok());

  note::Note owner_tampered = n;
  owner_tampered.owner_tag[0] ^= Byte{1};
  CHECK(!note::verify_opening(owner_tampered, opening, commitment.value()).ok());

  note::Opening b_tampered = opening;
  b_tampered.seed[note::kToeplitzBOffset] ^= Byte{1};
  CHECK(!note::verify_opening(n, b_tampered, commitment.value()).ok());

  note::Opening x_tampered = opening;
  x_tampered.x[0] ^= Byte{1};
  CHECK(!note::verify_opening(n, x_tampered, commitment.value()).ok());

  note::Commitment wrong_leaf = commitment.value();
  wrong_leaf.leaf[0] ^= Byte{1};
  CHECK(!note::verify_opening(n, opening, wrong_leaf).ok());

  note::Commitment wrong_c = commitment.value();
  wrong_c.c[0] ^= Byte{1};
  CHECK(!note::verify_opening(n, opening, wrong_c).ok());

  note::Commitment wrong_seed = commitment.value();
  wrong_seed.seed[0] ^= Byte{1};
  CHECK(!note::verify_opening(n, opening, wrong_seed).ok());
}

void test_toeplitz_rank() {
  // HOLO-NC-1 / HOLO-ND-6(e). A zero matrix has rank 0; a uniform T is full
  // rank except with negligible probability.
  const FixedBytes<note::kToeplitzBytes> zero_matrix{};
  CHECK(!note::toeplitz_full_rank(core::view_of(zero_matrix)));
  CHECK(!note::toeplitz_full_rank(core::view_of(zero_matrix).first(391)));

  const auto fresh = note::fresh_opening();
  CHECK(fresh.ok());
  CHECK(note::toeplitz_full_rank(core::view_of(fresh.value().seed).first(note::kToeplitzBytes)));
}

void test_output_rho() {
  // HOLO-NC-3. Deterministic in all inputs and domain separated by index and
  // by each nullifier.
  const auto nf1 = patterned<core::kHashBytes>(20);
  const auto nf2 = patterned<core::kHashBytes>(21);
  const auto randomness = patterned<core::kRhoBytes>(22);
  const auto other_randomness = patterned<core::kRhoBytes>(23);
  const auto other_nf = patterned<core::kHashBytes>(24);

  const auto base = note::derive_output_rho(nf1, nf2, 0, core::view_of(randomness));
  const auto again = note::derive_output_rho(nf1, nf2, 0, core::view_of(randomness));
  CHECK(base.ok());
  CHECK(again.ok());
  CHECK(same(base.value(), again.value()));

  const auto next_index = note::derive_output_rho(nf1, nf2, 1, core::view_of(randomness));
  CHECK(next_index.ok());
  CHECK(!same(base.value(), next_index.value()));

  const auto changed_nf1 = note::derive_output_rho(other_nf, nf2, 0, core::view_of(randomness));
  CHECK(changed_nf1.ok());
  CHECK(!same(base.value(), changed_nf1.value()));

  const auto changed_nf2 = note::derive_output_rho(nf1, other_nf, 0, core::view_of(randomness));
  CHECK(changed_nf2.ok());
  CHECK(!same(base.value(), changed_nf2.value()));

  const auto changed_r = note::derive_output_rho(nf1, nf2, 0, core::view_of(other_randomness));
  CHECK(changed_r.ok());
  CHECK(!same(base.value(), changed_r.value()));

  const auto short_randomness =
      note::derive_output_rho(nf1, nf2, 0, core::view_of(randomness).first(core::kRhoBytes - 1));
  CHECK(!short_randomness.ok());
  CHECK_EQ(short_randomness.code(), core::ErrCode::InvalidSize);

  const auto empty_randomness = note::derive_output_rho(nf1, nf2, 0, ByteView{});
  CHECK(!empty_randomness.ok());
  CHECK_EQ(empty_randomness.code(), core::ErrCode::InvalidSize);
}

void test_coinbase_rho() {
  // HOLO-NC-3. rho = H512(tag("rho-cb") || height || j || r).
  const auto randomness = patterned<core::kRhoBytes>(30);
  const auto other_randomness = patterned<core::kRhoBytes>(31);

  const auto base = note::derive_coinbase_rho(1'000, 0, core::view_of(randomness));
  const auto again = note::derive_coinbase_rho(1'000, 0, core::view_of(randomness));
  CHECK(base.ok());
  CHECK(again.ok());
  CHECK(same(base.value(), again.value()));

  const auto next_height = note::derive_coinbase_rho(1'001, 0, core::view_of(randomness));
  CHECK(next_height.ok());
  CHECK(!same(base.value(), next_height.value()));

  const auto next_index = note::derive_coinbase_rho(1'000, 1, core::view_of(randomness));
  CHECK(next_index.ok());
  CHECK(!same(base.value(), next_index.value()));

  const auto changed_r = note::derive_coinbase_rho(1'000, 0, core::view_of(other_randomness));
  CHECK(changed_r.ok());
  CHECK(!same(base.value(), changed_r.value()));

  const auto short_randomness =
      note::derive_coinbase_rho(1'000, 0, core::view_of(randomness).first(core::kRhoBytes - 1));
  CHECK(!short_randomness.ok());
  CHECK_EQ(short_randomness.code(), core::ErrCode::InvalidSize);

  // Domain separation between transaction and coinbase rho derivations.
  const auto nf1 = patterned<core::kHashBytes>(32);
  const auto nf2 = patterned<core::kHashBytes>(33);
  const auto output = note::derive_output_rho(nf1, nf2, 0, core::view_of(randomness));
  CHECK(output.ok());
  CHECK(!same(output.value(), base.value()));
}

void test_nullifier() {
  // HOLO-NC-4. Deterministic and separated by nk and rho.
  const auto nk = patterned<core::kKeyBytes>(40);
  const auto other_nk = patterned<core::kKeyBytes>(41);
  const auto rho = patterned<core::kRhoBytes>(42);
  const auto other_rho = patterned<core::kRhoBytes>(43);

  const auto base = note::nullifier(core::view_of(nk), rho);
  const auto again = note::nullifier(core::view_of(nk), rho);
  CHECK(base.ok());
  CHECK(again.ok());
  CHECK(same(base.value(), again.value()));

  const auto changed_key = note::nullifier(core::view_of(other_nk), rho);
  CHECK(changed_key.ok());
  CHECK(!same(base.value(), changed_key.value()));

  const auto changed_rho = note::nullifier(core::view_of(nk), other_rho);
  CHECK(changed_rho.ok());
  CHECK(!same(base.value(), changed_rho.value()));

  const auto short_key = note::nullifier(core::view_of(nk).first(core::kKeyBytes - 1), rho);
  CHECK(!short_key.ok());
  CHECK_EQ(short_key.code(), core::ErrCode::InvalidSize);
}

void test_dummy_rho() {
  // HOLO-NC-3. Fresh 64-byte randomness for every dummy input.
  const auto first = note::fresh_dummy_rho();
  const auto second = note::fresh_dummy_rho();
  CHECK(first.ok());
  CHECK(second.ok());
  CHECK(!same(first.value(), second.value()));
}

void test_memo_not_committed() {
  // HOLO-NC-1. The memo travels in the Datacron; it is not part of m.
  const note::Note a = make_note(5);
  note::Note b = a;
  b.memo = patterned<core::kMemoBytes>(200);
  CHECK(!same(a.memo, b.memo));

  const note::Opening opening = deterministic_opening(17);
  const auto commitment_a = note::open_note(a, opening);
  const auto commitment_b = note::open_note(b, opening);
  CHECK(commitment_a.ok());
  CHECK(commitment_b.ok());
  CHECK(same(commitment_a.value().seed, commitment_b.value().seed));
  CHECK(same(commitment_a.value().c, commitment_b.value().c));
  CHECK(same(commitment_a.value().leaf, commitment_b.value().leaf));
  note::Opening opened = opening;
  opened.seed = commitment_a.value().seed;
  CHECK(note::verify_opening(a, opened, commitment_a.value()).ok());
  CHECK(note::verify_opening(b, opened, commitment_b.value()).ok());
}

}  // namespace

int main() {
  test_toeplitz_packing();
  test_commitment_construction();
  test_fresh_commitment();
  test_tamper_rejection();
  test_toeplitz_rank();
  test_output_rho();
  test_coinbase_rho();
  test_nullifier();
  test_dummy_rho();
  test_memo_not_committed();
  return holocron::test::finish();
}
