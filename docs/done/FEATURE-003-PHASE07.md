# FEATURE-003-PHASE07 — RSA commands — DONE

## Summary

Added the RSA commands to the `enigma-crypto` CLI, exposing the library's `PublicKey` module (RSA key
generation, PKCS#1 encrypt/decrypt, sign/verify) with PEM key I/O:

- **`rsa keygen`** — generates an RSA key pair (`--size` bits, default 2048, minimum 512) and writes the
  public and private keys as PEM. Each key goes to its `--public-out`/`--private-out` file, or to standard
  output when the path is omitted (public block then private block). `--key-password` encrypts the private
  key PEM (AES-256-CBC, via `PemUtils.SavePrivateKey`); without it the private key is written unencrypted.
- **`rsa encrypt`** — PKCS#1-encrypts a single small block with a public key from `--public-key` (PEM).
- **`rsa decrypt`** — PKCS#1-decrypts a single block with a private key from `--private-key` (PEM),
  `--key-password` for an encrypted key.
- **`rsa sign`** — signs data with a private key; `--algo sha1|sha256|sha384|sha512` (default sha256)
  selects the `SHA*withRSA` signer.
- **`rsa verify`** — verifies a signature against data with a public key + `--algo`; the signature comes
  from `--signature` (+`--signature-encoding` hex/base64) or `--signature-file` (raw). A non-match exits 1.

Message bytes for `encrypt`/`decrypt`/`sign` flow through a shared `RsaMessageIo` helper (input from
`--in` file / inline `--text`/`--value` / stdin; output as raw bytes to `--out` or hex/Base64 on stdout).
`verify` reuses only the input side of that helper (it produces no byte output). Keys are read/written as
PEM via `PemUtils`. The `IPublicKeyServiceFactory` is constructed directly (no DI), mirroring the Desktop
app's Keys/RSA pages (FEATURE-002 PHASE07). **No library code changed.**

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `RsaMessageIo.cs` — `internal sealed` shared I/O helper for the byte-in/byte-out RSA ops. Declares
  `--in`/`--text`/`--value`/`--in-encoding` (input) and `--out`/`--encoding` (output, restricted to
  hex/base64); `AddTo` adds both sides, `AddInputTo` adds input only (for `verify`). `ResolveInputAsync`
  resolves the input bytes (file/inline/stdin, mutually-exclusive `--text`/`--value`); `RunAsync` resolves
  → applies a synchronous `byte[] -> byte[]` transform → writes the result. Reuses the PHASE01 shared layer
  (`InputResolver`, `OutputWriter`, `OutputEncodingParser`); no `--progress` (RSA is a single block).
- `RsaCommand.cs` — the `rsa` group with `keygen`/`encrypt`/`decrypt`/`sign`/`verify`. Constructs
  `PublicKeyServiceFactory` once (stateless, shared). Shared option factories (`--public-key`/
  `--private-key` required; `--key-password`; `--algo` via `AcceptOnlyFromAmong`) and helpers:
  `SignerAlgorithmFor` (token→`SHA*withRSA`), `LoadPublicKey` (rejects a private-key PEM), `LoadPrivateKey`
  (optional password), `ResolveSignatureAsync` (file/encoded, mutually exclusive), and `WriteKey` (per-key
  file-or-stdout PEM sink). `verify` throws `InvalidCipherTextException` on a non-match so
  `CommandExecution` maps it to exit 1.

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `rsa` (after `otp`); class doc updated with the
  RSA-phase clause.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE07 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `rsa keygen\|encrypt\|decrypt\|sign\|verify` with PEM key I/O (`--key-password`) | ✅ all subcommands present and wired |
| keygen → encrypt → decrypt round-trip | ✅ `--text "hello rsa"` → ciphertext → decrypt returns `68656c6c6f20727361` = "hello rsa" |
| sign → verify round-trip | ✅ sign → verify prints "Valid…", exit 0 (sha256 and sha512) |
| verify-fail → exit 1 | ✅ tampered data / wrong algo → `Cryptographic failure` on stderr, exit 1 |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)` (all
  projects, including Desktop).
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in earlier phases, not a project issue. The `MTP0001` line is a pre-existing
  test-tooling info message, not a compiler warning.)
- **Manual invocation** (built `enigma-crypto`) — all pass:
  - **keygen:** 2048-bit pair → valid `PUBLIC KEY` / `RSA PRIVATE KEY` PEM files; default (no `--*-out`) →
    two PEM blocks on stdout; `--key-password` → encrypted private-key PEM.
  - **encrypt/decrypt:** inline `--text` → hex ciphertext → decrypt round-trips exactly; stdin → raw `--out`
    file → decrypt from `--in` file → base64 matches `base64` of the input; encrypted key decrypts only
    with the correct `--key-password` (missing/empty password → exit 1).
  - **sign/verify:** sha256 and sha512 round-trips valid (exit 0); base64-encoded signature and raw
    `--signature-file` both verify; tampered data → exit 1; verify with a mismatched `--algo` → exit 1.
  - **root help** lists `rsa`; `rsa --help` lists the five subcommands.

## Deviations & follow-ups

- **RSA is single-block only (no hybrid/OAEP).** `encrypt`/`decrypt` use the library's PKCS#1 v1.5
  primitive, so the plaintext must fit one RSA block (≈ keysize/8 − 11 bytes); oversized input surfaces as
  a clean error (exit 2). This matches the library API and the Desktop RSA page. Hybrid (RSA-wrap +
  symmetric) encryption and OAEP padding are possible future enhancements, out of scope here.
- **Keys are file-only.** `--public-key`/`--private-key` (and `keygen`'s `--*-out`) are file paths; PEM is
  multi-line so inline/stdin key material was intentionally not offered (stdin is reserved for the message).
- **Signature output/input is hex/base64** (never base32), matching the Desktop app's binary-encoding
  choice for ciphertext/signatures and the `DigestIo` convention.
- **`keygen` runs generation inline** (synchronously) — no `IProgress`/cancellation. `GenerateKeyPair` is
  not cancellable in the library; a 4096-bit generation blocks for a moment. Kept inline rather than
  pretending cancellation works.
- **Wrong/empty private-key password maps to exit 1** (cryptographic failure): decrypting an AES-encrypted
  PEM with the wrong password fails the padding check inside BouncyCastle (`InvalidCipherTextException`),
  which `CommandExecution` already maps to exit 1. Reasonable — a wrong credential is a crypto failure.
- **PEM output carries a UTF-8 BOM.** `PemUtils` writes with `Encoding.UTF8` (BOM-emitting), so each PEM
  block (file or stdout) starts with a BOM. This is pre-existing library behaviour (also used by the
  Desktop app) and round-trips fine (`PemUtils.LoadKey`/`LoadPrivateKey` detect the BOM). Not introduced by
  this phase and left unchanged; a BOM-free PEM writer would be a library-level change.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI sources.
  No action taken (recommendation-only per the workflow).
