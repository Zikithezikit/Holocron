# Holocron

A privacy-first PoW cryptocurrency, implemented in C++20 from
`docs/holocron-protocol-capability-spec-v0.1.0.pdf` (the spec). The spec is the source of truth.
If code and spec disagree, the code is wrong, or the spec needs a written change. Never guess.

## Build and test

```sh
cmake --preset debug   && cmake --build --preset debug   && ctest --preset debug    # ASan + UBSan
cmake --preset release && cmake --build --preset release && ctest --preset release
clang-tidy -p build/debug <files>    # must be clean before a change is done
clang-format -i <files>
```

Read the spec as text with `pdftotext -layout docs/holocron-protocol-capability-spec-v0.1.0.pdf -`.

A change is done only when the debug and release builds pass with `-Werror`, all tests pass under
sanitizers, and clang-tidy reports nothing on the touched files.

## Layout: one module per spec area

| Module (`src/<m>`) | Spec section | Req. prefix | May depend on |
|---|---|---|---|
| core | Notation, Appendix B | n/a | nothing |
| crypto | Cryptographic suite | HOLO-CR | core |
| keys | Keys and addresses | HOLO-KA | crypto |
| note | Notes, commitments and nullifiers | HOLO-NC | keys |
| tree | Note commitment tree and anchors | HOLO-TR | crypto |
| tx | Transaction format | HOLO-TX | note, tree |
| proof | Transaction proof | HOLO-PF | tx |
| consensus | Blocks and consensus; Fees | HOLO-BC | tx, proof |
| delivery | Note delivery (Kaiburr, Datacron) | HOLO-ND | keys, note |
| net | Network layer | HOLO-NW | delivery |
| wallet | Wallet requirements; Backup | HOLO-WL | tx, proof, delivery, net |

Apps: `apps/holocrond` (full node, public data only), `apps/holocron-wallet`.
Dependencies go through `holocron_module(<name> DEPS ...)` only. Do not add an edge the table does
not allow; a full node must never link code that holds secrets (wallet, keys signing paths).

Headers live at `src/<m>/include/holocron/<m>/`, sources at `src/<m>/src/`, namespace `holocron::<m>`.

## Spec traceability

- Every function that implements a requirement cites it in one comment: `// HOLO-TX-3`.
- Every implemented requirement gets a test that names it (a negative test for every
  consensus or circuit constraint: a witness or input that breaks it must be rejected).
- Domain-separation tags come only from Appendix B, defined once in `core`. Never inline a tag string.
- Byte encodings are little-endian unless the spec says otherwise. Sizes in the spec (Datacron
  4,096 bytes, address 128 bytes and so on) are compile-time constants with `static_assert`s.

## Memory and secret safety rules (non-negotiable)

The spec's HOLO-IA-1 asks for a memory-safe language. We deviate (C++20), so these rules stand in:

- No owning raw pointers, no `new`/`delete`, no `malloc`/`free`. Use `std::unique_ptr`
  (`std::make_unique`), and `std::shared_ptr` only when ownership is really shared.
- Raw pointers and references are non-owning and must not outlive their owner.
- No C arrays, no pointer arithmetic. Use `std::array`, `std::vector`, `std::span`.
- No `reinterpret_cast`, no C-style casts, no `const_cast`. Narrowing goes through checked helpers.
- Parse untrusted bytes (network, chain, Datacrons) only via `std::span<const std::byte>` with
  explicit length checks. Reject on any malformed input, never `assert` on it.
- Secret material (ms, sk, nk, viewing keys, note openings, witnesses) lives in a dedicated
  zeroizing type, is never logged or printed, and is never copied implicitly.
- Code that touches secrets is constant-time: no branches, indexing or early exits on secret
  values (HOLO-IA-3). Mark such functions `// constant-time` and keep them reviewable.
- Use vetted libraries for primitives (SHA-3/KMAC, ML-KEM, McEliece, X448, ChaCha20, SLH-DSA).
  Prefer formally verified ones (HOLO-IA-2). Never hand-roll a primitive. Adding a dependency is
  a decision for the user: ask first.
- Errors: no exceptions across module boundaries for expected failures (invalid tx, bad proof).
  Return a result type; reserve exceptions for programmer errors and allocation failure.

## Working rules for agents

- Stay in the module you were asked to work on. Cross-module changes need a reason in the summary.
- Before writing a component, read its spec section in full, including its requirements table.
- Open issues in the spec (PoW function, fee units, issuance and so on) are not yours to decide.
  Stop and ask.
- Do not touch `docs/` except to add notes the user asked for.
