# Project memory

Working status file. `IMPLEMENTATION.md` describes the architecture; this file
records where the work stands, what was verified, and what is waiting on a
decision.

Last updated: 2026-12-02

## State

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `2776b86` docs: describe implemented protocol and command-line tools |
| Working tree | clean |
| Tests | 14/14 pass, debug (ASan/UBSan) and release |
| Warnings | `-Werror` clean |
| Static analysis | clang-tidy clean on all sources, apps and tests |
| Formatting | clang-format check clean |

Every module in the specification's dependency table is implemented: `core`,
`crypto`, `keys`, `note`, `tree`, `tx`, `proof`, `delivery`, `net`, `wallet`,
`consensus`, plus the `holocrond` and `holocron-wallet` offline tools. The
remaining work is all blocked on specification open issues or on a dependency
decision.

## Verified

```
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
cmake --preset release && cmake --build --preset release && ctest --preset release
```

Both runs are green. Tests are negative-first: each protocol constraint has at
least one input that must be rejected. Run the sanitizer build before tagging a
release.

## Decisions in force

- OpenSSL 3.5 supplies SHA3-512, SHAKE256, KMAC-256, ChaCha20, X448,
  ML-KEM-1024 and SLH-DSA-SHAKE-128s. No primitive is hand-rolled.
- Transactions are two-input/two-output with a fixed 128 KiB padded proof.
- Fee constants: floor 1,000 units, tip tiers {0, 1, 2, 4}, maximum 12.5% base
  fee change per epoch, 32-block epochs, 100-block anchor depth, 100-block
  coinbase maturity. Replace when the spec fixes the fee unit.
- Blocks are applied against a staged copy and committed only after every check
  passes.
- Consensus uses an injected `consensus::PowOracle` and an injected block
  subsidy through `BlockContext`.
- Domain tags `Ms`, `Block`, `Txid`, `TxRoot`, `CoinbaseRoot`, `Directory` and
  `Stamp` are defined once in `core/tags.hpp` and documented as additions to
  Appendix B.
- Anything without a backend fails closed: a non-empty `block.block_proof` is
  rejected with `Unsupported`, and proof/coinbase verifiers are injected.

## Waiting on the specification owner

1. **STARK arithmetization.** SHA3-512 and KMAC256 inside the STARK are an open
   issue (HOLO-PF-7). Until it is resolved there is no prover or verifier, and
   `kTxProofBytes` stays a 128 KiB placeholder.
2. **Coinbase proof.** Same circuit technology as item 1 (HOLO-BC-5).
3. **Proof of work.** Function, block interval, difficulty adjustment and
   issuance schedule are all unspecified. Nothing in the implementation fixes
   them.
4. **Fee unit.** The base-fee unit is described as a per-version constant but
   never fixed.
5. **Mixnet packet format.** Post-quantum Sphinx/Outfox framing is open;
   `net::PacketTransport` is the seam.
6. **Migration transactions (HOLO-AG-2).** Depends on the old and new proof
   systems, so it cannot be defined yet.
7. **Memory-safe language (HOLO-IA-1).** This implementation is C++20 with the
   documented substitutes. Either record the deviation or revisit it before
   mainnet.

## Dependency survey, 2026-12-02

Checked whether ready-made backends exist for the blocked items.

### Classic McEliece

Both **PQClean** (`crypto_kem/mceliece6960119`, public domain) and **liboqs**
(Apache-2.0, same upstream code) provide exactly the sizes the spec names:
1,047,319-byte public key, 194-byte ciphertext, 13,948-byte secret key.

The liboqs advisory is a problem:

- Classic McEliece was **disabled by default on 2026-10-20** by the OQS
  technical steering committee, citing recent cryptanalysis reports, a BSI
  recommendation and the lack of upstream maintenance. It is support tier 3.
- The 6960119 parameter set fails memory-leak testing on x86-64 with clang at
  `-O2` and `-O3`. This conflicts with the project rule that tests pass under
  ASan/LSan.
- The implementation may not be constant-time and uses large stack frames.
- Upstream is unmaintained.

There is no OpenSSL or otherwise actively maintained backend for this parameter
set. The gap is therefore a specification question, not just an engineering one.

Options, in order of preference:

1. Ask whether mceliece6960119 stays in the spec. A different, maintained
   parameter set would remove the advisory entirely.
2. If it stays, vendor PQClean's `clean` variant under `third_party/` behind a
   `HOLOCRON_WITH_MCELIECE` option, build that translation unit without LSan
   expectations (or at `-O1`), and record the advisory in
   `IMPLEMENTATION.md`. The existing interfaces already accept caller-supplied
   keys and ciphertexts, so no module API changes.
3. Do not adopt liboqs silently. Its default build no longer includes the
   algorithm.

### STARK

The open issue splits into two different problems:

- *Keccak for Fiat-Shamir and Merkle commitments only*: solved. **Winterfell**
  (Rust, `Sha3_256`) and **ethSTARK** (C++, Keccak-based, reference quality)
  both work today.
- *KMAC-SHA3-512 arithmetized inside the trace*: the permutation is solved by
  **Plonky3** `p3-keccak-air` (Keccak-f AIR over BabyBear and binary fields);
  keccak256 AIRs also exist in SP1 and risc0. The sponge glue for SHA3-512 and
  KMAC256 (rate 136, cSHAKE domain separation, `right_encode`, `bytepad`) has to
  be written on top.

None of these are C++ except ethSTARK, so a Rust component would need FFI or a
separate process. The library choice should follow the arithmetization decision,
not precede it.

### Mixnet

**Katzenpost** (`core/sphinx`, Go) and **Nym** (`sphinx`, Rust) are mature,
maintained Sphinx implementations with hybrid post-quantum KEMs and test
vectors. There is no C++ implementation, and adopting either one would decide
the packet format, which the spec leaves open. Katzenpost's vectors are the best
reference once the format is chosen.

### Proof of work

Not a library gap. Candidate functions have implementations; the spec has to
pick one first.

## Next steps

1. Raise the McEliece advisory and the STARK arithmetization question with the
   specification owner. Both change what "complete" means.
2. On a decision, wire the chosen backend behind a CMake option without changing
   module interfaces.
3. Re-run the debug, release, sanitizer and clang-tidy gates before any tag.

The implementation is unaudited. It must not be used to hold value.
