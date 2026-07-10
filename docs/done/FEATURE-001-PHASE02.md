# FEATURE-001-PHASE02 — HMAC module — DONE

## Summary
Added a general-purpose **HMAC** (RFC 2104) module under the new `Enigma.Cryptography.Hmac`
namespace, mirroring the `Hash` module's Service+Factory shape. `HmacService` exposes both a
**synchronous** `byte[] ComputeHmac(byte[] data)` and an **async streaming**
`Task<byte[]> ComputeHmacAsync(Stream, IProgress<int>?, CancellationToken)` (ArrayPool-backed,
per-chunk progress, cancellation), matching the library's stream-module conventions.

The secret key is supplied at service creation and is **caller-owned** — the service uses the array
as-is and never clears it (consistent with the KDF convention). A fresh `HMac` is created and
`Init`-ed on every call, so a single instance is safe to reuse across sequential calls. The
per-algorithm factory (`HmacServiceFactory`) offers `CreateHmacSha1Service` / `CreateHmacSha256Service`
/ `CreateHmacSha512Service`, each `(byte[] key, int bufferSize = 4096)` — no enum, exactly the
`HashServiceFactory` pattern.

This is the second primitive in the TOTP dependency chain (Base32 → **HMAC** → HOTP → TOTP +
provisioning); PHASE03 (HOTP) will consume `IHmacServiceFactory`.

## Files / modules touched
**Created**
- `src/Enigma.Cryptography/Hmac/IHmacService.cs` — sync + async HMAC contract.
- `src/Enigma.Cryptography/Hmac/HmacService.cs` — BouncyCastle `HMac` + `KeyParameter`, caller-owned key.
- `src/Enigma.Cryptography/Hmac/IHmacServiceFactory.cs` — SHA1/SHA256/SHA512 factory contract.
- `src/Enigma.Cryptography/Hmac/HmacServiceFactory.cs` — factory impl over `Sha1/Sha256/Sha512Digest`.
- `src/UnitTests/Hmac/HmacSha1Tests.cs` — RFC 2202 vectors (7 cases).
- `src/UnitTests/Hmac/HmacSha256Tests.cs` — RFC 4231 vectors (6 cases).
- `src/UnitTests/Hmac/HmacSha512Tests.cs` — RFC 4231 vectors (6 cases).
- `src/UnitTests/Hmac/hmac-sha1.csv`, `hmac-sha256.csv`, `hmac-sha512.csv` — `key,data,hmac` hex vectors.

**Modified**
- `src/UnitTests/UnitTests.csproj` — added the three CSV `<None Update … PreserveNewest>` entries.
- `docs/roadmap.md`, `docs/plan/FEATURE-001.md` — status updates (PHASE02 → DONE; base item stays
  IN PROGRESS with PHASE03/04 remaining).

## Acceptance criteria — met
- **RFC 2202** (HMAC-SHA1) and **RFC 4231** (HMAC-SHA256/SHA512) vectors pass. ✓
- **Sync == async**: every theory case asserts both `ComputeHmac` and `ComputeHmacAsync` equal the
  expected MAC, and equal each other. ✓
- Build clean (0 warnings). ✓

## Build / test evidence
- `dotnet build -warnaserror` → **Build succeeded, 0 Warning(s), 0 Error(s)** (netstandard2.0 + net8.0 + net10.0 tests).
- Focused: `dotnet test -- --filter-namespace "UnitTests.Hmac"` → **Passed: 19, Failed: 0**.
- Full suite: `dotnet test` → **Passed: 1274, Failed: 0, Skipped: 0** (1255 baseline + 19 new).

## Deviations & follow-ups
- **Test-vector generation.** The three CSVs were generated from the exact RFC-specified inputs
  (keys/data) using Python's independent `hmac` implementation, then committed. This reproduces the
  RFC 2202 / RFC 4231 published digests and turns each test into a cross-check between BouncyCastle
  and a second implementation on the standard inputs. RFC 4231 Test Case 5 (128-bit truncation) is
  omitted — the API returns the full-length MAC, so the truncation-only vector is not applicable.
- **Test runner requires `DOTNET_ROOT`.** The net10.0 test host fails to launch
  (`app-launch-failed`, missing runtime) unless `DOTNET_ROOT=/home/jo/.dotnet` is exported (SDK
  lives under `~/.dotnet`, not `/usr/share/dotnet`). Environment setup only; not a code issue.
  (Already noted in PHASE01.)
- **`dotnet test --filter` is silently ignored** (warning `MTP0001`): the project uses
  Microsoft.Testing.Platform (xUnit v3), so VSTest-style `--filter` does nothing and the whole suite
  runs. Use `-- --filter-namespace "..."` / `-- --filter-class "*ClassName"` instead. `CLAUDE.md`
  still documents the old `--filter "FullyQualifiedName~..."` form — worth a later docs pass (out of
  scope here). (Already noted in PHASE01.)
- **Line endings (recommendation only, per workflow):** the repo still has no `.gitattributes` and
  `core.autocrlf` is unset; the working tree intermittently reports whole-file CRLF↔LF churn (this
  run started clean after `git restore .`). Consider a `.gitattributes` `* text=auto eol=lf` rule as
  a **separate** task. No action taken.
