# FEATURE-003-PHASE02 — Symmetric ciphers (block + stream) commands — DONE

## Summary

Added the first two crypto subcommand groups to the `enigma-crypto` CLI, on top of the PHASE01
scaffolding: **`block encrypt|decrypt`** (12 engines × ECB/CBC/SIC/GCM) and
**`stream encrypt|decrypt`** (ChaCha20 RFC 7539, original ChaCha20, Salsa20). Both reuse the shared
PHASE01 I/O layer (file / inline `--text`/`--value` / stdin input, raw `--out` file or encoded stdout,
`--progress` → stderr, error → exit-code mapping) and construct the library factories directly (no DI),
mirroring the Desktop app's per-mode option/validation decisions. No library code changed.

Payload plumbing common to all four subcommands was factored into a new `Commands/PayloadIo.cs` so the
subcommands only differ in their cipher-specific options (algorithm/mode/padding/key material).

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `PayloadIo.cs` — the shared payload I/O for the symmetric subcommands: builds and adds the
  `--in`/`--text`/`--value`/`--in-encoding` (input), `--out`/`--encoding` (output) and `--progress`
  options, and runs a cipher op over the resolved input — resolve bytes (file → inline → stdin) into a
  buffered `MemoryStream`, apply the `CipherOperation` delegate, write the result via `OutputWriter`.
  Wires the PHASE01 `StderrProgressReporter` (total = input length) when `--progress` is set; enforces
  `--text`/`--value` mutual exclusion via `CommandValidation.MutuallyExclusive`.
- `BlockCipherCommand.cs` — `block encrypt|decrypt`. Options: `--algo/-a`
  (aes, serpent, camellia, twofish, blowfish, des, 3des, cast5, idea, seed, aria, sm4),
  `--mode/-m` (ecb, cbc, sic, gcm), `--padding` (pkcs7|iso7816|iso10126|x923, default pkcs7; ecb/cbc only),
  `--key/-k`, `--iv`/`--nonce` (alias; required for every mode except ecb), `--key-encoding`
  (hex|base64|base32, default hex; governs key/iv/aad), and GCM `--mac-size` (default 128) / `--aad`.
  Token→engine/mode/padding via `private static` switch helpers with defensive default arms; IV
  requirement enforced by hand with `CommandValidation.RequiredWhen`; stateless library factories held
  as `static readonly` singletons.
- `StreamCipherCommand.cs` — `stream encrypt|decrypt`. Options: `--algo/-a`
  (chacha20-rfc7539, chacha20, salsa20), `--key/-k`, `--nonce/-n`, `--key-encoding`
  (hex|base64|base32, default hex). Token→service via a defensive switch helper.

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `block` and `stream` before `rand`.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE02 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `echo`/file round-trips per algorithm | ✅ file round-trip (CBC+PKCS7) for all 12 block engines; stdin/inline round-trip for AES in ecb/cbc/sic/gcm; file + stdin round-trip for all 3 stream ciphers |
| GCM tamper → exit 1 | ✅ flipping a ciphertext byte and decrypting → `InvalidCipherTextException` → exit 1; wrong-key GCM decrypt → exit 1 |
| Build clean | ✅ `dotnet build Enigma.Cryptography.slnx` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — an
  environment quirk, not a project issue.)
- **Manual invocation** (built `enigma-crypto.dll`, 25/25 checks passed):
  - `--help` shows `block`, `stream`, `rand`; `block --help` shows `encrypt`/`decrypt`.
  - Block file round-trip (encrypt `--in`→`--out`, decrypt `--in`→`--out`, `cmp` equal) for
    aes/serpent/camellia/twofish/blowfish/des/3des/cast5/idea/seed/aria/sm4.
  - AES stdin→hex→inline `--value` round-trip for ecb/cbc/sic/gcm.
  - GCM tamper → exit 1; GCM wrong key → exit 1.
  - Missing `--iv`/`--nonce` for cbc → usage error, exit 2; `--text` + `--value` together → exit 2.
  - Stream file round-trips (chacha20-rfc7539/chacha20/salsa20); Salsa20 stdin→base64→inline round-trip.
  - `--progress` prints the progress line to stderr only, leaving encoded ciphertext clean on stdout.

## Deviations & follow-ups

- **Buffered file I/O (accepted, consistent with PHASE01):** the shared I/O layer resolves input to a
  `byte[]` (`InputResolver.ResolveAsync`), so file/stdin data is fully buffered in memory before the
  cipher runs rather than streamed. This matches the byte[]-based layer the plan says to reuse and is
  fine for the CLI's typical inputs; true large-file streaming (open file streams and thread them
  straight into the library's stream API) is a sensible **future** enhancement, not required here.
- **Lenient option handling:** `--padding` is ignored for sic/gcm, and `--mac-size`/`--aad` are ignored
  outside gcm (same behaviour as the Desktop app) — no error is raised for a harmless mismatch.
- **`--key-encoding` vocabulary:** key material is decoded as hex/base64/base32 (the CLI's shared
  encoding set), not UTF-8. The Desktop app also offers UTF-8 for key text; adding a UTF-8 option for
  keys is a possible future convenience.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI
  sources. No action taken (recommendation-only per the workflow).
