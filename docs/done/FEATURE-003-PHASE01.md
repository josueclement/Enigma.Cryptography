# FEATURE-003-PHASE01 — Scaffolding & I/O conventions — DONE

## Summary

Created the new **`src/Enigma.Cryptography.Cli`** console application (AssemblyName **`enigma-crypto`**),
the CLI companion to the Avalonia desktop app. This phase delivers the scaffolding every later phase
builds on: the `System.CommandLine` 2.0.9 root command, the shared I/O layer (input resolution, output
writing with encoding selection, a stderr progress reporter), consistent error → stderr → exit-code
mapping, cross-option validation helpers, and a `rand` smoke command that exercises the output pipeline
end-to-end. Like the Desktop app, the CLI composes the library directly via `ProjectReference` (no shared
layer) and changes no library code.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/`:**
- `Enigma.Cryptography.Cli.csproj` — net10.0, `Exe`, `AssemblyName enigma-crypto`, `RootNamespace`
  `Enigma.Cryptography.Cli`, `LangVersion 14`, `Nullable enable`, `ImplicitUsings disable`,
  `TreatWarningsAsErrors true`, `IsPackable false`; `Version 4.4.0` (+ `IncludeSourceRevisionInInformationalVersion=false`)
  so `--version` reports a coherent product number; `PackageReference System.CommandLine 2.0.9`;
  `ProjectReference` → the core library (BouncyCastle types flow transitively for the error mapper).
- `Program.cs` — `Main`: builds the root command, parses, invokes, and remaps System.CommandLine's
  parse-error exit code (1) to the CLI's usage code (2) so `1` stays reserved for cryptographic failure.
- `CliApplication.cs` — `BuildRootCommand()`; adds the `rand` subcommand (later phases add their groups).
- `ExitCodes.cs` — `Success 0`, `CryptographicFailure 1`, `Error 2` (usage/I/O/other), `Cancelled 130`.
- `CommandExecution.cs` — `RunAsync(...)`: the shared try/catch wrapper mapping
  `OperationCanceledException`→130, `InvalidCipherTextException`→1, `UsageException`→2, and a top-level
  catch-all→2 (clean one-line stderr message, no stack trace, deterministic exit code).
- `CommandValidation.cs` — `UsageException` + conditional-requirement helpers (`Required`,
  `RequiredWhen`, `MutuallyExclusive`) for cross-option rules System.CommandLine can't express.
- `Io/OutputEncodingType.cs` — `OutputEncodingType` enum (Hex/Base64/Base32) + `OutputEncodingParser`
  (token↔enum with a defensive default arm; `IEncodingService` factory; `Tokens` for `AcceptOnlyFromAmong`).
- `Io/InputResolver.cs` — resolves input bytes in precedence order **`--in` file → inline → stdin**;
  `FromText` (UTF-8) / `FromEncoded` inline decoders; file/stdin readers with token-cancellation.
- `Io/OutputWriter.cs` — raw bytes to `--out` file, else encoded text (single line) to stdout.
- `Io/StderrProgressReporter.cs` — `IProgress<int>` consuming the library's per-chunk byte-delta
  convention, rendering a percentage/byte-count line to stderr (keeps stdout clean for results).
- `Commands/RandCommand.cs` — `rand --size/-s <n> [--encoding/-e hex|base64|base32] [--out/-o <file>]`.

**Modified:**
- `Enigma.Cryptography.slnx` — added the CLI project to the `/src/` folder.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — FEATURE-003 → `IN PROGRESS`; PHASE01 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `enigma-crypto --help` works | ✅ prints root description, options (`--help`/`--version`), and the `rand` command; exit 0 |
| `enigma-crypto --version` works | ✅ prints `4.4.0`; exit 0 |
| Solution builds with zero warnings | ✅ `dotnet build Enigma.Cryptography.slnx` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |
| Trivial `rand` smoke | ✅ hex/base64/base32 stdout + raw `--out` file (8 bytes) round-trip; exit codes verified |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
  `System.CommandLine 2.0.9` restored cleanly; all project outputs produced.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344`.
- **Manual invocation** (built `enigma-crypto.dll`):
  - `--version` → `4.4.0` (exit 0); `--help` → root help (exit 0).
  - `rand --size 16` → 32 hex chars (exit 0); `-e base64` / `-e base32` → correct encodings (exit 0).
  - `rand -s 8 --out r.bin` → 8 raw bytes written (exit 0).
  - `rand --size 0` → `Error: --size must be greater than zero.` on stderr (exit 2).
  - Parse failures — missing `--size`, `-e bogus`, unknown command → help/error on stderr (exit 2).
- **New automated app tests:** none — per the plan, per-phase verification is a clean build + manual
  invocation; the library suite remains the automated safety net.

## Deviations & follow-ups

- **No IHost/DI (divergence from `dotnet-solution-setup` default):** that skill says every app builds an
  `IHost`; the FEATURE-003 plan explicitly opts out (stateless CLI, factories constructed directly, "DI
  only if it earns its keep"). Followed the plan; flagging the divergence as required by the skill.
- **Exit-code remap beyond the plan's literal text:** System.CommandLine returns `1` on parse errors,
  which collides with the plan's `1 = cryptographic failure`. Added a remap (parse errors → `2`) in
  `Program.cs` to honor the plan's exit-code *contract*. This is the intended "consistent exit-code
  mapping" PHASE01 owns; noted here for visibility.
- **Shared-layer members not yet consumed:** `InputResolver`, `StderrProgressReporter`, and the
  `CommandValidation` helpers are delivered as ready infrastructure but are not exercised by `rand`
  (which has no input and no streaming). They are consumed starting PHASE02 (symmetric ciphers: stdin/
  file input, `--progress`, GCM cross-option rules). They compile and type-check against the real
  library/`System.CommandLine` API.
- **`rand` ownership:** the plan lists `rand` under PHASE05 (Encoding & utilities). PHASE01's acceptance
  explicitly sanctions a "trivial `rand` smoke", so a minimal version lives here to exercise the output
  pipeline. PHASE05 owns the finalized utilities group and may keep or extend this command as-is.
- **Test-run environment note (not a code issue):** running `dotnet test` here required
  `DOTNET_ROOT=/home/jo/.dotnet` (the apphost otherwise could not locate the runtime). The UnitTests
  project also emits a pre-existing `MTP0001` MSBuild notice about VSTest properties under
  Microsoft.Testing.Platform — unrelated to this phase.
- **Line endings (recommendation only):** the working tree carried a pre-existing 79-file CRLF↔LF churn
  (discarded before branching, no content changes). No churn observed on the new CLI files. A repo-level
  `.gitattributes` `* text=auto eol=lf` rule (with `git add --renormalize .`) would stop the recurrence;
  **not** actioned as part of this phase.
