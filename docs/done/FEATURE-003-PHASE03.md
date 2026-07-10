# FEATURE-003-PHASE03 — Hashing & HMAC commands — DONE

## Summary

Added the `hash` and `hmac` subcommands to the `enigma-crypto` CLI. **`hash`** computes a digest
(MD5, SHA-1, SHA-256, SHA-512, or SHA-3 with `--bits` 224/256/384/512, default 512); **`hmac`**
computes a keyed MAC (HMAC-SHA1/SHA256/SHA512) with the key supplied encoded via `--key`/`--key-encoding`.
Both reuse the PHASE01 shared I/O layer (file / inline `--text`/`--value` / stdin input, raw `--out`
file or encoded stdout, `--progress` → stderr, error → exit-code mapping) and construct the library
factories directly (no DI), mirroring the Desktop app's per-module option decisions. No library code
changed.

Digest-specific I/O common to both commands was factored into a new `Commands/DigestIo.cs` — the digest
analogue of PHASE02's `PayloadIo`. It differs from `PayloadIo` in two ways: the operation *returns* the
digest bytes (one-way) rather than transforming an output stream, and the stdout encoding is restricted
to **hex/Base64** (the plan's digest convention — `default hex for digests/MACs`), while `--out` still
writes raw bytes.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `DigestIo.cs` — the shared digest I/O helper: builds and adds the
  `--in`/`--text`/`--value`/`--in-encoding` (input), `--out`/`--encoding` (output, hex|base64 only) and
  `--progress` options, and runs a `DigestOperation` over the resolved input — resolve bytes
  (file → inline → stdin) into a buffered `MemoryStream`, apply the operation to get the digest, write it
  via `OutputWriter`. Wires the PHASE01 `StderrProgressReporter` (total = input length) when `--progress`
  is set; enforces `--text`/`--value` mutual exclusion via `CommandValidation.MutuallyExclusive`.
- `HashCommand.cs` — `hash`. Options: `--algo/-a` (md5, sha1, sha256, sha512, sha3),
  `--bits` (224|256|384|512, default 512; SHA-3 only, ignored otherwise), plus the `DigestIo` options.
  Token→service via a `private static` switch helper with a defensive default arm; stateless
  `HashServiceFactory` held as a `static readonly` singleton.
- `HmacCommand.cs` — `hmac`. Options: `--algo/-a` (sha1, sha256, sha512), `--key/-k`, `--key-encoding`
  (hex|base64|base32, default hex), plus the `DigestIo` options. Empty key rejected as a usage error
  (mirrors the Desktop page); token→service via a defensive switch helper.

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `hash` and `hmac` (between `stream` and `rand`);
  doc comment updated.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE03 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| Known-vector spot check (`echo -n abc \| enigma-crypto hash --algo sha256`) | ✅ matches `ba7816bf…20015ad`; MD5/SHA-1/SHA-512/SHA3-224/256/384/512 also match NIST vectors |
| HMAC correctness | ✅ HMAC-SHA1/SHA256/SHA512 match RFC 4231 / RFC 2202 Test Case 2 |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in PHASE02, not a project issue.)
- **Manual invocation** (built `enigma-crypto.dll`):
  - `hash` for `abc` via stdin, `--text`, and `--value 616263` (hex) — all three input forms produce the
    same SHA-256 digest; MD5/SHA-1/SHA-512 and SHA-3 224/256/384/512 all match known vectors.
  - `--encoding base64` renders the digest as Base64; `--out <file>` writes the raw 32-byte digest
    (`od` confirms the bytes equal the hex digest).
  - `hmac` for key `Jefe` / data `what do ya want for nothing?`: HMAC-SHA1 = `effcdf6a…9a7c79`,
    HMAC-SHA256 = `5bdcc146…64ec3843`, HMAC-SHA512 = `164b7a7b…8bce737` (RFC 4231/2202). Key accepted as
    hex and Base64 (`--key-encoding base64`); data accepted via stdin and `--text`.
  - Exit codes: success → 0; unknown `--algo` → 2; empty `--key` → 2; `--text` + `--value` together → 2.

## Deviations & follow-ups

- **Digest output restricted to hex/Base64:** unlike the cipher payload path (`PayloadIo`, which offers
  hex/base64/base32), `DigestIo`'s `--encoding` accepts only hex/base64 — matching the plan's
  "default hex for digests/MACs" and the Desktop app's `Hex`/`Base64` digest options. `--out` still
  writes raw bytes for any consumer. (`--in-encoding` for `--value` keeps the full hex/base64/base32 set.)
- **`--bits` leniency:** `--bits` is only consulted for `--algo sha3` and silently ignored for the other
  algorithms — same "ignored for other modes" pattern as PHASE02's `--padding`/`--mac-size`.
- **Empty HMAC key rejected:** an empty decoded `--key` is a usage error (exit 2), mirroring the Desktop
  page. BouncyCastle would technically accept a zero-length key, but rejecting it is the safer default.
- **Buffered file I/O (accepted, consistent with PHASE01/02):** input is resolved to a `byte[]` and
  buffered before hashing; true large-file streaming remains a possible future enhancement.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI
  sources. No action taken (recommendation-only per the workflow).
