<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/holocron-lockup-white.svg">
    <img src="assets/logo/holocron-lockup.svg" alt="Holocron" width="420">
  </picture>
</p>

A proof-of-work cryptocurrency built for long-lived transaction privacy. The protocol is defined in
[`docs/holocron-protocol-capability-spec-v0.1.0.pdf`](docs/holocron-protocol-capability-spec-v0.1.0.pdf).

Status: implementation in progress against the draft specification. The module
layers, cryptographic suite, key hierarchy, notes, Merkle tree, transactions,
fees, block validation, Datacron delivery, network scheduling and wallet
plumbing are in place. Protocol open issues and the deliberately unimplemented
proof backend are recorded in [`IMPLEMENTATION.md`](IMPLEMENTATION.md). The code
has not been audited; do not use it to hold value.

## Build

Requires CMake 3.28+, Ninja and GCC 13+ or Clang 17+.

```sh
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

See [`CLAUDE.md`](CLAUDE.md) for module layout, safety rules and contribution conventions.

## Command-line tools

Both binaries are offline utilities over the implemented module APIs:

```sh
./build/debug/apps/holocrond/holocrond help
./build/debug/apps/holocron-wallet/holocron-wallet help
```

`holocrond` parses transactions and mixnet directory documents, computes fees
and transaction proof-of-work stamp inputs, and never links the wallet key
hierarchy. `holocron-wallet` inspects backups without printing secrets, samples
uniform release times and splits payments into denominations. Neither binary is
a full network node or a funded wallet while the proof, Classic McEliece and
proof-of-work backends remain open issues.

## Known deviation from the spec

HOLO-IA-1 requires a memory-safe language and names Rust as the reference choice. This
implementation uses C++20 with enforced substitutes: hardened standard library, sanitizers in
debug, `-Werror`, and a clang-tidy profile that rejects owning raw pointers, manual memory
management, C arrays and unsafe casts. This deviation should be recorded in the spec or revisited.
