<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/holocron-lockup-white.svg">
    <img src="assets/logo/holocron-lockup.svg" alt="Holocron" width="420">
  </picture>
</p>

A proof-of-work cryptocurrency built for long-lived transaction privacy. The protocol is defined in
[`docs/holocron-protocol-capability-spec-v0.1.0.pdf`](docs/holocron-protocol-capability-spec-v0.1.0.pdf).

Status: skeleton only. Modules and build are in place, and no protocol logic exists yet.

## Build

Requires CMake 3.28+, Ninja and GCC 13+ or Clang 17+.

```sh
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

See [`CLAUDE.md`](CLAUDE.md) for module layout, safety rules and contribution conventions.

## Known deviation from the spec

HOLO-IA-1 requires a memory-safe language and names Rust as the reference choice. This
implementation uses C++20 with enforced substitutes: hardened standard library, sanitizers in
debug, `-Werror`, and a clang-tidy profile that rejects owning raw pointers, manual memory
management, C arrays and unsafe casts. This deviation should be recorded in the spec or revisited.
