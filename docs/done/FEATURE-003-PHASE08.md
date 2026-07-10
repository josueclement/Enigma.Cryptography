# FEATURE-003-PHASE08 — PQC commands — DONE

## Summary

Added the post-quantum commands to the `enigma-crypto` CLI, exposing the library's `PQC` module
(ML-DSA signatures and ML-KEM key encapsulation) with PEM key I/O:

- **`mldsa keygen`** — generates an ML-DSA key pair at `--level 44|65|87` (default 65) and writes the
  public and private keys as PEM (`--public-out`/`--private-out`, or stdout when omitted).
  `--key-password` encrypts the private-key PEM (AES-256-CBC via `PemUtils.SavePrivateKey`).
- **`mldsa sign`** — signs data with a private key; `--deterministic` selects deterministic signing.
- **`mldsa verify`** — verifies a signature against data with a public key; the signature comes from
  `--signature` (+`--signature-encoding` hex/base64) or `--signature-file` (raw). A non-match exits 1.
- **`mlkem keygen`** — generates an ML-KEM key pair at `--level 512|768|1024` (default 768), same PEM
  writing / `--key-password` handling as `mldsa keygen`.
- **`mlkem encapsulate`** — produces an encapsulation (to transmit) and the shared secret from a public
  key. Each value goes to its `--encapsulation-out`/`--secret-out` file (raw), or is printed as a labelled
  `encapsulation:`/`secret:` line on stdout, encoded per `--encoding` (hex/base64).
- **`mlkem decapsulate`** — recovers the shared secret from an encapsulation with a private key.

Every subcommand carries a `--level`/`-l` option: the library builds a service per security level (via
`IMLDsaServiceFactory`/`IMLKemServiceFactory`), so the level used to sign/verify/encapsulate/decapsulate
must match the level the key was generated at. This mirrors the Desktop app's PQC page, where a single
level selector governs keygen and all operations. Keys are read/written as PEM via `PemUtils`; the byte
input/output for `mldsa sign`, `mldsa verify`, and `mlkem decapsulate` flows through a shared
`PqcMessageIo` helper. Factories are constructed directly (no DI), mirroring the Desktop PQC page
(FEATURE-002 PHASE08). **No library code changed.**

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `PqcKeyIo.cs` — `internal static` shared PEM-key plumbing for both PQC groups. Option factories
  (`--public-key`/`--private-key` required, `--key-password` for load/save, `--public-out`/`--private-out`);
  `LoadPublicKey` (rejects a private-key PEM), `LoadPrivateKey` (optional password), and `WriteKeyPair`
  (public unencrypted + private optionally encrypted, per-key file-or-stdout PEM sink). Mirrors the RSA
  key helpers but is shared across `mldsa`/`mlkem`.
- `PqcMessageIo.cs` — `internal sealed` shared byte-in/byte-out helper (same shape as `RsaMessageIo`):
  `--in`/`--text`/`--value`/`--in-encoding` (input) and `--out`/`--encoding` (output, hex/base64 only);
  `AddTo`/`AddInputTo`, `ResolveInputAsync`, and `RunAsync` (resolve → synchronous `byte[] -> byte[]`
  transform → write). Reuses the PHASE01 layer (`InputResolver`, `OutputWriter`, `OutputEncodingParser`).
- `MlDsaCommand.cs` — the `mldsa` group (`keygen`/`sign`/`verify`). Constructs `MLDsaServiceFactory` once
  (stateless, shared); `--level` (`AcceptOnlyFromAmong` 44/65/87) selects the service; `--deterministic`
  toggles deterministic signing; `verify` throws `InvalidCipherTextException` on a non-match (→ exit 1) and
  reuses the RSA-style `ResolveSignatureAsync` (file/encoded, mutually exclusive).
- `MlKemCommand.cs` — the `mlkem` group (`keygen`/`encapsulate`/`decapsulate`). Constructs
  `MLKemServiceFactory` once; `--level` (512/768/1024) selects the service; `encapsulate` writes its two
  outputs via a small `WriteValueAsync` (raw-to-file or labelled encoded stdout line); `decapsulate` uses
  `PqcMessageIo` (encapsulation in → secret out).

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `mldsa` and `mlkem` (after `rsa`); class doc updated
  with the PQC-phase clause.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE08 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `mldsa keygen\|sign\|verify`, `mlkem keygen\|encapsulate\|decapsulate` (levels 44/65/87, 512/768/1024) | ✅ all subcommands present and wired, `--level` on each |
| sign → verify round-trip per level | ✅ levels 44/65/87 → verify prints "Valid…", exit 0 |
| verify-fail → exit 1 | ✅ tampered data → `Cryptographic failure` on stderr, exit 1 (all levels) |
| encapsulate → decapsulate round-trip per level | ✅ levels 512/768/1024 → recovered secret equals encapsulated secret |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build` (`Enigma.Cryptography.slnx`) → `Build succeeded. 0 Warning(s), 0 Error(s)`
  (all projects, including Desktop).
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in earlier phases, not a project issue. The `MTP0001` line is a pre-existing
  test-tooling info message, not a compiler warning.)
- **Manual invocation** (built `enigma-crypto`) — all pass:
  - **mldsa:** keygen at 44/65/87 → valid PEM key pairs; sign (inline `--text`, raw `--out` signature) →
    verify (`--signature-file`) valid, exit 0, at all three levels; tampered data → exit 1; piped stdin
    sign → hex `--signature` verify round-trips; `--deterministic` yields a stable signature (two runs
    match) that differs from the randomized one; encrypted private key signs with the right
    `--key-password` and fails (`pad block corrupted`, exit 1) with a wrong one.
  - **mlkem:** keygen at 512/768/1024 → valid PEM key pairs; encapsulate → decapsulate recovers the exact
    secret at all three levels; encapsulate prints both `encapsulation:`/`secret:` labelled lines on stdout
    (hex and base64), or writes raw `--encapsulation-out`/`--secret-out` files (raw secret file hex-encodes
    to the decapsulated value); encrypted private key decapsulates with the right password; decapsulating
    with a mismatched `--level` fails cleanly (exit 2).
  - **root help** lists `mldsa` and `mlkem`; each `--help` lists its three subcommands.

## Deviations & follow-ups

- **`--level` is required on every subcommand (not just keygen).** The library exposes one service per
  security level and the signer/KEM are built from that per-level service, so sign/verify/encapsulate/
  decapsulate all need the level. It must match the key's generation level; a mismatch surfaces as a clean
  error (exit 2 for ML-KEM length mismatch; ML-DSA verify simply returns false → exit 1). This is faithful
  to the library API and mirrors the Desktop PQC page. A possible future enhancement is to infer the level
  from the loaded key's parameters and drop the option — out of scope here.
- **`PqcMessageIo` overlaps `RsaMessageIo`.** Both are near-identical single-block byte-in/byte-out helpers
  (hex/base64). Kept separate, consistent with the codebase's per-family I/O-helper convention (`PayloadIo`,
  `DigestIo`, `KdfIo`, `RsaMessageIo`) and the plan's accepted duplication trade-off. Unifying the two (and
  the RSA/PQC key helpers) into one generic helper is a possible future cleanup, deliberately not done here
  to avoid touching the DONE PHASE07 code.
- **`encapsulate` prints two labelled lines on stdout by default** (`encapsulation:`/`secret:`), matching
  the `otp parse` multi-value style, since it genuinely produces two outputs. Routing either to a
  `--*-out` file writes raw bytes and suppresses its stdout line. Not a single pipeable blob — that is
  inherent to KEM (two outputs).
- **Keys are file-only** (as in RSA): `--public-key`/`--private-key` and `keygen`'s `--*-out` are file
  paths; PEM is multi-line, so inline/stdin key material was intentionally not offered (stdin is reserved
  for the message/encapsulation).
- **Signature / encapsulation / secret encodings are hex/base64** (never base32), matching the Desktop
  app's binary-encoding choice and the RSA/`DigestIo` convention.
- **`keygen` runs generation inline** (synchronous) — no `IProgress`/cancellation, as `GenerateKeyPair` is
  not cancellable in the library. Same choice as the RSA phase.
- **PEM output carries a UTF-8 BOM** (`PemUtils` writes with BOM-emitting `Encoding.UTF8`). Pre-existing
  library behaviour, round-trips fine, unchanged here — same note as PHASE07.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI sources.
  No action taken (recommendation-only per the workflow).
