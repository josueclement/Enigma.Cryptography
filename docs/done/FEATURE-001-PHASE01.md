# FEATURE-001-PHASE01 — Base32 encoder — DONE

## Summary
Added a hand-rolled RFC 4648 Base32 encoder as `Base32Service : IEncodingService`, slotting into
the existing `DataEncoding` module beside `Base64Service`/`HexService` (no factory, matching the
encoder convention). `Encode` produces canonical **padded** output; `Decode` is **tolerant** of
letter case, embedded whitespace, and missing padding, and rejects out-of-alphabet characters with
`FormatException`. Also surfaced through `EncodingExtensions` as `ToBase32String()` /
`FromBase32String()` via a `static readonly` singleton, matching the C# 14 `extension(...)` pattern.

This is the first primitive in the TOTP dependency chain; later phases (HMAC → HOTP → TOTP +
provisioning) consume it.

## Files / modules touched
**Created**
- `src/Enigma.Cryptography/DataEncoding/Base32Service.cs` — RFC 4648 Base32 encode/decode.
- `src/UnitTests/DataEncoding/Base32ServiceTests.cs` — 25 tests.

**Modified**
- `src/Enigma.Cryptography/Extensions/EncodingExtensions.cs` — added `Base32Service` singleton,
  `ToBase32String()` (byte[] block) and `FromBase32String()` (string block).
- `docs/roadmap.md`, `docs/plan/FEATURE-001.md` — status updates (base item → IN PROGRESS,
  PHASE01 → DONE).

No `.csproj` change: PHASE01 uses inline `[Theory]` vectors, not a CSV (CSV plumbing begins at
PHASE02 per the plan).

## Acceptance criteria — met
- RFC 4648 §10 vectors pass **both directions** (`f`→`MY======` … `foobar`→`MZXW6YTBOI======`). ✓
- Round-trip, empty input, tolerant decode (lowercase / spaces / missing padding), and
  invalid-character rejection all covered. ✓
- Build clean; existing tests unaffected (no regressions). ✓

## Build / test evidence
- `dotnet build` → **Build succeeded, 0 Warning(s), 0 Error(s)** (netstandard2.0 + net8.0).
- Focused: `dotnet test -- --filter-class "*Base32ServiceTests"` → **Passed: 25, Failed: 0**.
- Full suite: `dotnet test` → **Passed: 1255, Failed: 0, Skipped: 0**.

## Deviations & follow-ups
- **Test runner requires `DOTNET_ROOT`.** The net10.0 test host fails to launch
  (`app-launch-failed`, missing runtime) unless `DOTNET_ROOT=/home/jo/.dotnet` is exported — the
  SDK/runtime live under `~/.dotnet`, not `/usr/share/dotnet`. Environment setup only; not a code
  issue.
- **`dotnet test --filter` is silently ignored** here (warning `MTP0001`): the project uses
  Microsoft.Testing.Platform (xUnit v3), so VSTest-style `--filter` does nothing and the whole
  suite runs. Use `-- --filter-class "*ClassName"` instead. `CLAUDE.md` still documents the old
  `--filter "FullyQualifiedName~..."` form — worth updating in a later docs pass (out of scope here).
- **Line endings (recommendation only, per workflow):** the repo has no `.gitattributes` and
  `core.autocrlf` is unset; the working tree intermittently reports whole-file CRLF↔LF churn
  (git's stat cache reconciled it to clean this run). Consider a `.gitattributes`
  `* text=auto eol=lf` rule as a **separate** task. No action taken.
