# Holocron implementation notes

This repository is a C++20 implementation of the Holocron protocol capability
specification, version 0.1.0 (`docs/holocron-protocol-capability-spec-v0.1.0.pdf`).
The specification is the source of truth. Where this implementation cannot yet
match it, the gap is listed below rather than guessed away.

## Build and test

Requires CMake 3.28+, Ninja, OpenSSL 3.5+ and a compiler with C++20 support.

```sh
cmake --preset debug   && cmake --build --preset debug   && ctest --preset debug
cmake --preset release && cmake --build --preset release && ctest --preset release
```

The debug preset enables AddressSanitizer and UndefinedBehaviorSanitizer. Both
presets compile with `-Werror`. `clang-format` and `clang-tidy` configuration
live in `.clang-format` and `.clang-tidy`.

## Module map

| Module | Spec area | Requirement prefix | Depends on |
|---|---|---|---|
| `core` | Notation, Appendix B | n/a | nothing |
| `crypto` | Cryptographic suite | HOLO-CR | core |
| `keys` | Keys and addresses | HOLO-KA | crypto |
| `note` | Notes, commitments, nullifiers | HOLO-NC | keys |
| `tree` | Note commitment tree, anchors | HOLO-TR | crypto |
| `tx` | Transaction format, fees | HOLO-TX, HOLO-BC-6 | note, tree |
| `proof` | Transaction proof | HOLO-PF | tx |
| `consensus` | Blocks, consensus, fees | HOLO-BC | tx, proof |
| `delivery` | Kaiburr combiner, Datacrons | HOLO-ND | keys, note |
| `net` | Mixnet directory and scheduling | HOLO-NW | delivery |
| `wallet` | Wallet requirements, backup | HOLO-WL, HOLO-ND-7 | tx, proof, delivery, net |

Dependencies are declared only through `holocron_module(<name> DEPS ...)`. The
node binary links `consensus` and `net`; it does not link `keys`, `wallet` or
any signing path, so it cannot hold spending material.

## Implemented components

### Core

- Byte vocabulary (`std::byte`, `std::span`, fixed-size arrays), checked
  little-endian `Writer`/`Reader`, `Result<T>`/`Status`, zeroizing
  `SecretBytes`.
- Protocol constants with compile-time assertions: hash size, note message
  size, Toeplitz dimensions, commitment seed and opening sizes, tree depth,
  anchor epoch and depth, coinbase maturity, address and Datacron sizes.
- Appendix B tags defined once. Tags used by this implementation but absent
  from Appendix B are listed under "Additions to Appendix B".

### Crypto

OpenSSL 3.5 wrappers for every primitive in the suite. No primitive is
implemented locally.

- SHA3-512 for ledger hashing (HOLO-CR-1).
- SHAKE256 as the XOF and KMAC256 for keyed derivation and MACs (HOLO-CR-2).
- ChaCha20 with a zero nonce for one-message Datacron encryption.
- ML-KEM-1024 (FIPS 203), X448 (RFC 7748) and SLH-DSA-SHAKE-128s (FIPS 205).
- `random_bytes` mixes the operating-system CSPRNG with hardware entropy when
  available (`/dev/hwrng`), so it is never weaker than the CSPRNG alone
  (HOLO-CR-7).
- Constant-time MAC verification via `verify_kmac256`.
- Known-answer tests for the tagged hash and KMAC construction, RFC 7748 X448,
  ML-KEM round trips and SLH-DSA.

### Keys and addresses

- Master secret: 64 CSPRNG bytes mixed through SHAKE256 with a wallet-held
  seed (HOLO-KA-1).
- `sk = KMAC(ms, tag("sk"))`, `ak = KMAC(sk, tag("ak"))`,
  `nk = KMAC(sk, tag("nk"))`, `dk_seed = KMAC(ms, tag("dk"))` (HOLO-KA-2).
- Diversified owner tags, per-address ML-KEM/X448 key pairs, inbox tokens and
  per-KEM seeds from independent KMAC calls (HOLO-KA-3, HOLO-KA-7).
- Address records at the fixed 1,049,081-byte layout and 128-byte addresses
  (`H512(tag("addr") || record) || provider id || inbox token`).
- Record-hash verification before use (HOLO-KA-4), valid-until checks against
  the payment release window (HOLO-KA-8), viewing keys and the optional
  per-epoch delivery ratchet (HOLO-KA-9).

### Notes, commitments and nullifiers

- Halevi-Micali commitment: random affine Toeplitz matrix over GF(2),
  1,088 x 2,048, with `b = m xor T*x`, `c = H512(tag("cm") || x)` and
  `leaf = H512(tag("leaf") || s || c)` (HOLO-NC-1, HOLO-NC-2).
- Full-rank check on T for recipients (HOLO-ND-6(e)).
- Output rho and coinbase rho derivations (HOLO-NC-3), and
  `nf = KMAC(nk, tag("nf") || rho)` (HOLO-NC-4).
- The memo is not committed; it travels in the Datacron.

### Note commitment tree and anchors

- Sparse depth-48 SHA3-512 Merkle tree with level domain separation, empty
  constants and append-only paths (HOLO-TR-1).
- Anchor epochs every 32 blocks; eligibility at 100 blocks deep, limited to the
  two most recent eligible epochs; most-recent-eligible selection (HOLO-TR-2,
  HOLO-TR-3).
- Wallets can rebuild the full tree and any path locally (HOLO-TR-4).

### Transactions and fees

- Fixed 2-in-2-out layout: version, anchor, two nullifiers, two output leaves,
  tier and a fixed-length padded proof. Every transaction of the version has
  the same byte length (HOLO-TX-1, HOLO-TX-2).
- `sighash = H512(tag("sighash") || version || anchor || nf_1 || nf_2 ||
  leaf_1 || leaf_2 || tier)`.
- Tip tiers 0/1/2/4; fee `base_fee(anchor) + tip(tier)`; overflow-checked
  (HOLO-TX-3).
- Cheap checks in the specified order: version, tier, distinct nullifiers
  (HOLO-TX-4, HOLO-TX-5).
- EIP-1559-style base-fee update with a 12.5% per-epoch cap and a floor
  (HOLO-BC-6).
- Proof-of-work stamp input bound to the transaction id (HOLO-TX-6).

### Transaction proof plumbing

- Statement, witness, padding, initial Fiat-Shamir transcript and Merkle-node
  helper.
- Verifier interface injected by consensus. The library ships no permissive
  verifier.

### Blocks and consensus

- Fixed 286-byte header encoding with version, height, previous block,
  transaction root, coinbase root, directory hash, timestamp, difficulty and
  nonce; block id and both roots are domain-separated hashes (HOLO-BC-1,
  HOLO-BC-4).
- Transaction and coinbase roots hash a little-endian count followed by the
  entries in order, including for an empty list.
- Block application with injected proof, coinbase-proof and proof-of-work
  verifiers. Structural checks run before expensive verification; a non-empty
  block proof fails with `Unsupported` because no block-proof backend exists
  (HOLO-BC-4, HOLO-BC-5).
- Application validates against a staged copy of the chain and commits only
  after every check passes, so a rejected block leaves the height, tip, tree,
  anchors, spent set, pending coinbase, epoch accounting and base fee unchanged.
- Spent-nullifier set, anchor eligibility, per-anchor-epoch base fees and
  deferred coinbase insertion at the maturity depth (HOLO-BC-3, HOLO-BC-4,
  HOLO-BC-6, HOLO-TR-2, HOLO-TR-3).
- Bounded mempool with proof-of-work stamp admission and deterministic
  highest-tier-first order; capacity pressure evicts one lowest-tier entry
  (HOLO-TX-5, HOLO-TX-6).

### Note delivery

- Kaiburr combiner over three shared secrets, three ciphertexts and the record
  hash (HOLO-ND-1).
- Key-committing Datacron encryption: `enc_key = KMAC(K, tag("enc"))`, ChaCha20
  with a zero nonce, and a KMAC tag over the whole header and ciphertext
  (HOLO-ND-2). Exact 4,096-byte Datacron (HOLO-ND-3).
- Payload encoding for value, owner tag, rho, commitment seed, opening, memo
  and zero padding.
- Ack-board identifiers and acknowledgement values.
- Static recipient checks: owner tag and full-rank T (HOLO-ND-6).

### Network layer

- Directory document encoding with strict length checks.
- Threshold SLH-DSA signature verification over the encoded document
  (HOLO-NW-7).
- On-chain directory hash check, block-hash entry-node selection, fixed-size
  packet padding, constant-rate sender and constant-rate mailbox poller
  (HOLO-NW-1, HOLO-NW-2, HOLO-NW-4, HOLO-NW-5).

### Wallet

- Intent storage before scheduling, legal state transitions and due-intent
  selection (HOLO-WL-11).
- Uniform release scheduling within a bounded window (HOLO-WL-6).
- Standard-denomination payment splitting (HOLO-WL-8).
- Backup format carrying the master secret, current delivery seed, received
  note openings and pending intents (HOLO-ND-7).
- Constant-work mailbox processing interface (HOLO-WL-3).

### Applications

- `holocrond` is an offline node utility: it parses transactions and prints
  their public fields, computes fees and base-fee updates, builds transaction
  proof-of-work stamp inputs, and decodes or hashes mixnet directory documents.
  It does not link `keys` or `wallet`, so the node process cannot hold spending
  material.
- `holocron-wallet` is an offline wallet utility: it inspects backups while
  printing only public metadata, samples uniform release times from caller
  randomness, and splits payment values into a caller-supplied denomination
  table.
- Both binaries are command-line wrappers over the module APIs. They are not
  full network clients: block production, transaction proving, mempool relay
  and mailbox processing need the backends listed under deliberate gaps.

## Deliberate gaps

These are spec open issues or missing vetted backends. The code exposes an
interface and fails closed rather than inventing behaviour.

1. **STARK prover and verifier.** The spec leaves efficient arithmetization of
   SHA3-512 and KMAC256 inside the STARK open, and HOLO-PF-7 requires a
   published knowledge-soundness argument. No production prover or verifier is
   included. Consensus takes a `proof::ProofVerifier`; tests inject their own.
   A proof is a fixed 128 KiB placeholder (`kTxProofBytes`) until the measured
   size is published (HOLO-TX-7).

2. **Coinbase proof.** HOLO-BC-5 needs the same circuit technology. Consensus
   takes an injected `proof::CoinbaseVerifier` and checks the arithmetic sum and
   maturity itself.

3. **Classic McEliece.** No vetted OpenSSL backend exists, and adding a
   dependency is a project decision. `keys::make_address_record` accepts the
   fixed-size McEliece public key from the caller; `delivery::kaiburr_key`
   consumes the caller's ciphertext. ML-KEM-1024 and X448 are fully wired.

4. **Proof of work.** The concrete SHA3-based function, block interval,
   difficulty adjustment and issuance schedule are open. Consensus uses an
   injected `PowOracle`; the block subsidy comes from `BlockContext`. Nothing
   here fixes those parameters.

5. **Fee unit.** The spec calls the base-fee unit a per-version constant without
   fixing it. The implementation uses a floor of 1,000 units, tip tiers
   {0, 1, 2, 4} and a 12.5% cap. These are constants to replace when the spec
   fixes them.

6. **Mixnet packet format.** Post-quantum Sphinx/Outfox framing is open.
   `net::PacketTransport` is the injected transport; directory handling,
   scheduling and padding are implemented around it.

7. **Migration transactions (HOLO-AG-2).** The spec requires a migration
   transaction definition before mainnet. It depends on the old and new proof
   systems, so this implementation does not define one.

8. **Formal hiding proof (HOLO-NC-6) and audits (HOLO-IA-4).** Out of scope for
   code; the statistical argument is the one in the spec, not a new proof.

## Additions to Appendix B

Appendix B does not list tags for several hashes the protocol needs. They are
defined once in `core/tags.hpp` with the same `holocron/v1/` prefix:

| Tag | Use |
|---|---|
| `ms` | mixing the master secret with the wallet seed |
| `block` | block id |
| `txid` | transaction id |
| `tx-root` | block transaction root |
| `cb-root` | block coinbase root |
| `directory` | mixnet directory document hash |
| `stamp` | proof-of-work stamp input |

This is a spec gap to close in a future revision, not a new protocol feature.

## Encoding decisions

The spec fixes field order and sizes but leaves a few byte-level choices open.
These are implemented once and pinned by tests:

- Integers are little-endian.
- The diversifier `d` is 4 bytes little-endian wherever it is hashed or fed to
  KMAC.
- Merkle inner-node level is 8 bytes little-endian in
  `H512(tag("node") || level || left || right)`.
- Toeplitz bits are packed little-endian within bytes. The seed is
  `T[0..392) || b[392..528)`; `T[i][j] = t[2047 + i - j]`.
- Padded proofs carry a 4-byte little-endian encoded length followed by the
  encoded proof and zero fill to the fixed size.
- Address record offsets: version 0, valid-until 2, owner tag 10, ML-KEM key
  74, McEliece key 1,642, X448 key 1,048,961, provider id 1,049,017, inbox
  token 1,049,049.
- Datacron offsets: version 0, ML-KEM ciphertext 2, McEliece ciphertext 1,570,
  X448 ciphertext 1,764, payload ciphertext 1,820, tag 4,032.

## Safety posture

- No owning raw pointers, `new`/`delete`, `malloc`/`free`, C arrays, pointer
  arithmetic, `reinterpret_cast` or C-style casts in module code.
- Untrusted bytes are parsed through `std::span<const std::byte>` and
  length-checked readers; malformed input returns an error.
- Secrets live in non-copyable `core::SecretBytes` and are zeroized on
  destruction. Secret comparisons go through `core::bytes_equal`.
- Expected failures return `Result<T>`/`Status`; exceptions do not cross module
  boundaries.
- Cryptographic primitives come from OpenSSL; no primitive is hand-rolled.

HOLO-IA-1 names a memory-safe language. This implementation uses C++20 with the
substitutes above. That deviation should be recorded in the spec or revisited
before mainnet.

## Testing

Each module has a plain test executable registered with CTest. Tests are
negative-first: every protocol constraint has at least one input that breaks it
and must be rejected. Coverage includes:

- known-answer tests for the primitives;
- commitment opening tampering and rank rejection;
- Merkle path round trips, anchor eligibility boundaries and append-only
  behaviour;
- transaction size, version, tier, nullifier and fee boundaries;
- Datacron tampering and wrong-key rejection;
- directory truncation and signature-threshold failures;
- intent transitions, scheduling bounds and backup corruption;
- proof padding and statement binding;
- consensus header/root encoding, block rejection paths, anchor rules, deferred
  coinbase maturity, epoch fees and mempool eviction with injected verifiers;
- both command-line entry points building and dispatching their help command.

The code has not been audited. Do not use it to hold value.
