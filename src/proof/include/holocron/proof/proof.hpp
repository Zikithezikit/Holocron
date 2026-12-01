#pragma once
// Spec: Transaction proof (HOLO-PF-*).
//
// The STARK prover/verifier itself is blocked by the spec's open issue on
// arithmetizing SHA3-512 and KMAC256 inside the circuit (HOLO-PF-3, HOLO-PF-7).
// This module fixes the statement, witness, transcript binding, padding and
// the verifier interface so consensus can be implemented and tested with an
// injected verifier. No permissive verifier lives in the library.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "holocron/core/bytes.hpp"
#include "holocron/core/core.hpp"
#include "holocron/core/result.hpp"
#include "holocron/core/secret.hpp"
#include "holocron/note/note.hpp"
#include "holocron/tx/tx.hpp"

namespace holocron::proof {

// Public statement: anchor, both nullifiers, both output leaves, the sighash
// and the fee. Sizes follow the transaction layout.
struct Statement {
  core::FixedBytes<core::kHashBytes> anchor{};
  core::FixedBytes<core::kHashBytes> nf1{};
  core::FixedBytes<core::kHashBytes> nf2{};
  core::FixedBytes<core::kHashBytes> leaf1{};
  core::FixedBytes<core::kHashBytes> leaf2{};
  core::FixedBytes<core::kHashBytes> sighash{};
  std::uint64_t fee{0};

  [[nodiscard]] core::Bytes encode() const;
  [[nodiscard]] static core::Result<Statement> decode(core::ByteView bytes);
};

// One transaction input witness.
struct InputWitness {
  note::Note note{};
  note::Opening opening{};
  std::vector<core::FixedBytes<core::kHashBytes>> path;  // 48 siblings
  std::uint64_t leaf_index{0};
  core::SecretBytes sk;  // spending key, 64 bytes
  std::uint32_t diversifier{0};
};

struct OutputWitness {
  note::Note note{};
  note::Opening opening{};
  core::FixedBytes<core::kRhoBytes> randomness{};  // r_j, 64 bytes
};

// Full private witness: exactly two inputs and two outputs. Dummy slots have
// value zero (HOLO-PF-8).
struct Witness {
  std::array<InputWitness, 2> inputs;
  std::array<OutputWitness, 2> outputs;
};

// A versioned, fixed-length proof blob. HOLO-PF-5.
struct PaddedProof {
  core::Bytes bytes;
};

[[nodiscard]] core::Status check_padded_size(core::ByteView proof) noexcept;

// Pads an encoder's output to kTxProofBytes with zeros and a length prefix; an
// oversized proof is rejected, never truncated.
[[nodiscard]] core::Result<PaddedProof> pad(core::ByteView encoded);

// A verifier is injected by consensus. A test verifier may exist in tests, but
// the library never ships an accept-all implementation.
class ProofVerifier {
 public:
  virtual ~ProofVerifier() = default;
  ProofVerifier(const ProofVerifier&) = delete;
  ProofVerifier& operator=(const ProofVerifier&) = delete;
  ProofVerifier(ProofVerifier&&) = delete;
  ProofVerifier& operator=(ProofVerifier&&) = delete;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  // HOLO-PF-1: the proof must enforce every clause of the statement.
  [[nodiscard]] virtual core::Status verify(const Statement& statement,
                                            core::ByteView proof) const = 0;

 protected:
  ProofVerifier() = default;
};

// Coinbase proof interface (HOLO-BC-5). The statement is the block height, the
// block subsidy, the tips, and the coinbase leaves and openings.
class CoinbaseVerifier {
 public:
  virtual ~CoinbaseVerifier() = default;
  CoinbaseVerifier(const CoinbaseVerifier&) = delete;
  CoinbaseVerifier& operator=(const CoinbaseVerifier&) = delete;
  CoinbaseVerifier(CoinbaseVerifier&&) = delete;
  CoinbaseVerifier& operator=(CoinbaseVerifier&&) = delete;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual core::Status verify(
      std::uint64_t height, std::uint64_t subsidy,
      const std::vector<core::FixedBytes<core::kHashBytes>>& leaves,
      core::ByteView proof) const = 0;

 protected:
  CoinbaseVerifier() = default;
};

// Initial Fiat-Shamir transcript: H512(tag("sighash") || statement). Binding
// the sighash is what makes the proof a signature over the transaction.
[[nodiscard]] core::FixedBytes<core::kHashBytes> transcript_initial(const Statement& statement);

// HOLO-PF-4: in-proof Merkle commitments use SHA3-512.
[[nodiscard]] core::FixedBytes<core::kHashBytes> merkle_node(core::ByteView left,
                                                             core::ByteView right);

}  // namespace holocron::proof
