# Changelog

All notable changes to this project are documented here.

## Unreleased

### Added

- Zig `0.18.0-dev` (master) support: compat shims for `ArrayListUnmanaged`
  and the unmanaged hash-map API, plus a build guard for the C ABI smoke
  test link on master.

- C ABI: hash (`sha256`/`hash256`/`hash160`), P2PKH address decode, DER ECDSA
  sign/verify, transaction txid (raw/hex) and P2PKH locking-script builder,
  with header declarations and C smoke tests.
- Compile-only checks for README/docs Zig snippets (`tests/docs_snippets.zig`).

### Fixed

- BIP39 mnemonics and passphrases are NFKD-normalized before seed derivation
  and validation (BIP39 requires NFKD), including fullwidth and decomposed
  Unicode forms.

## 0.4.0 - 2026-12-27

### Added

- Full public API documentation: `///` docs on every public function, type and
  error set (539/539 `pub fn`), plus `//!` module docs for all 88 modules.
- `CONTRIBUTING.md` and `SECURITY.md`, including the corpus and fuzz workflow.
- `zig build check`: compiles libraries, the C ABI smoke test, benchmark and
  examples without running them. CI cross-compiles `x86_64-windows` and
  `aarch64-macos` with both supported Zig versions.
- CI job for bounded `fuzz` targets and a Zig `0.16.0` / `0.17.0` matrix, plus
  native macOS/Windows test runs and cross-compilation checks.

### Changed

- One canonical key type: `crypto.PrivateKey` / `crypto.PublicKey` are now the
  same types as `primitives.ec.PrivateKey` / `primitives.ec.PublicKey`
  (re-exported), instead of two parallel implementations. `compat.ecies` takes
  the canonical types, and `ec.PrivateKey` gained the `signDigest256` alias.
  Callers that used the old low-level `crypto.PublicKey.bytes` field should use
  `toCompressedSec1()`.
- `Input.source_transaction` was removed. Ancestry is resolved explicitly with
  `beef.Ancestry` (passed to `atomicBeefFromTransactionWithOptions` or
  `spv.verifyWithAncestry`), so hydrated pointers can never dangle after a map
  mutation. `sourceOutputForInput` now returns the input's `source_output`.
- The project supports Zig `0.16.0` and `0.17.0` (`minimum_zig_version =
  0.16.0`). CI runs Debug, ReleaseSafe and ReleaseFast on both versions. The Go
  corpus job is required and pinned to a full go-sdk commit SHA.
- The canonical formatter is Zig 0.16.0: the 0.17 formatter rewrites
  `@intFromEnum`/`@enumFromInt` to builtins that do not exist in 0.16.

### Fixed

- Windows builds: `util.randomBytes` links `bcryptprimitives` and compares the
  `ProcessPrng` `BOOL` result correctly.
- `docs/examples/keys-and-messages.md` no longer constructs a public key from
  the removed `.bytes` field; the `benchmark` uses `toCompressedSec1()`.
- `standard.isMultiSigOut` rejection tests no longer read an undefined byte
  (failed in ReleaseFast under Zig 0.16.0).
- `zig build fuzz` on Zig 0.16.0 reports a clear error instead of failing
  inside the std test runner (`-ffuzz` requires Zig 0.17.0).
- `http_post` keeps the Zig 0.16 `HostName` compatibility path.

## 0.3.1 - 2026-12-14

### Fixed

- `standard.isP2PK` / `isMultiSigOut` propagate allocation errors instead of
  silently classifying a script as non-standard.
- `bip32.parseAlloc` rejects a root key with a parent fingerprint or child
  number.
- `OP_NUM2BIN` reports `ElementTooBig` (node `PUSH_SIZE`) for an oversized
  target, and `OP_TUCK` uses the shared stack-depth accounting.
- Key-share integrity tags propagate public key errors; Schnorr proof
  verification returns false instead of an error for `z = 0`.
- `finalizeSigned` / `finalizeSignedAllP2pkh` roll the builder back when fee
  application or signing fails.
- Varint parsing is canonical for BEEF, BUMP and preimage as well.
- `nowSecs` / `nowMilli` never read an uninitialized `timespec`.
- Benchmark `go.mod` uses a relative sibling checkout instead of the
  author's absolute path.
- Documented that `DerSignature.fromDer` only bounds-copies (strict DER is a
  script policy applied later).

### Changed

- CI runs the test suite in ReleaseSafe too, and the Go corpus job is now a
  required check (pinned to go-sdk `9af7ce7`).

## 0.3.0 - 2026-12-14

### Added

- C ABI smoke test compiled against `include/bsvz.h` and linked with
  `libbsvz_c`; the header is installed by `zig build`.
- Fuzz targets for transaction and extended-format parsing, BUMP, BEEF,
  preimage, script execution and BRC-77/78 decoding (`zig build fuzz --fuzz=N`).
- `examples` build step: every example is compiled so it cannot rot.
- `primitives.money.max_money` / `isValidAmount`, `DRBG.deinit`,
  `AtomicBeefOptions` and random change distribution for fees.
- `MerklePath.computeRoot` is bounded by a memoized lookup budget, and BEEF
  atomic-prefix nesting is capped.

### Changed

- Script op counting matches the node: every opcode above `OP_16` counts
  (executed or not), `CHECKMULTISIG` adds its key count, and the budget is
  per script. `shouldExecute` is O(1).
- `util.randomBytes` reports CSPRNG failures instead of returning
  uninitialized bytes; `SymmetricKey.newFromRandom` and other entry points
  propagate the error. Windows uses `ProcessPrng`, so the library
  cross-compiles for Windows and macOS.
- `PrivateKey.fromBytes` rejects zero and scalars above the curve order;
  `PublicKey.fromSec1` rejects the SEC1 identity encoding.
- `newTransactionFromBeef` supports BEEF v2. `atomicBeefFromTransaction` is
  strict by default (`allow_partial` is now opt-in).
- C ABI functions gained output capacity parameters (breaking for C callers).
- `build.zig.zon` ships `include/`, `docs/`, `benchmarks/` and `assets/`.

### Fixed

- Memory safety: `CHECKMULTISIG` freed uninitialized stack slots; integer
  overflow in parser bounds checks (transaction, output, preimage, script,
  sighash); double free in `newTransactionFromBeef`; `Beef.clone` deinit of
  uninitialized BUMPs; exponential `getOffsetLeaf` recursion and BUMP panics;
  BRC-77 out-of-bounds slices on truncated signatures; `SIGHASH_SINGLE`
  out-of-range indexing under `FORKID|CHRONICLE`; `minInt / -1` in
  `OP_DIV`/`OP_MOD`.
- Crypto: unhandled `getrandom` errors; `u256` overflow in key-share field
  addition; key-share memory leaks and duplicate share retries; non
  constant-time ECIES MAC comparison; `no_key` Electrum payloads longer than
  69 bytes; zeroization of DRBG, WIF, BIP32 and ECIES key material.
- Script: pushes after a post-Genesis early `OP_RETURN`; nested `OP_RETURN`
  treated as the state separator; `CHECKSIG` inside an unlocking script
  signing the wrong scriptCode; unbounded `CHECKMULTISIG` allocation.
- Transaction / SPV / broadcast: builder ancestry use-after-free; satoshi
  range validation; SPV trust of unproven transactions without inputs; ARC
  status panics and HTTP status handling; Taal error bodies; response
  decompression and error-path leaks.
- Documentation: broken examples, over-claimed BRC rows (19/36/75 marked
  partial), stale module list and trace field names.
