# CODE-REVIEW-001 · PHASE09 — [Medium] Build & process hygiene

## Summary

Closed the build/process-hygiene gaps from the review. Five of the six sub-items were applied; the CI/CD
sub-item was **declined by the user**. Plus the related `GeneratePackageOnBuild` cleanup:

| # | Sub-item | Outcome |
|---|----------|---------|
| 1 | No CI/CD | **Declined by the user** — no CI/CD workflows added (`.github/workflows/*` were implemented, then removed at the user's request). |
| 2 | No `global.json` | **Applied** — pins SDK `10.0.100`, `rollForward: latestFeature` (any 10.0.1xx feature band). |
| 3 | No `Directory.Build.props` / `Directory.Packages.props` | **Applied** — shared metadata + Central Package Management (all `PackageReference` versions centralized). |
| 4 | Leftover `src/ConsoleApp1` | **Applied** — `git rm`'d the scratch project. |
| 5 | Warnings-as-errors inconsistency | **Applied** — `TreatWarningsAsErrors` moved to `Directory.Build.props` → now solution-wide (library + tests included), removed the redundant per-project copies from CLI/Desktop. |
| 6 | Thin `.editorconfig` | **Applied** — enriched with naming conventions + C# style/formatting rules; `EnforceCodeStyleInBuild=true` makes the warning-level subset a build gate. |
| — | `GeneratePackageOnBuild=true` (flagged in the finding) | **Applied** — removed from the library; packaging now happens explicitly via `dotnet pack`, not on every local build. |

### Central Package Management (#3)

`Directory.Packages.props` sets `ManagePackageVersionsCentrally=true` and declares every dependency as a
`PackageVersion`; each project's `PackageReference` now carries no `Version` attribute. This kills the
Avalonia `12.0.5`-×5 drift risk called out in the finding. The Desktop's conditional
`AvaloniaUI.DiagnosticsSupport` `IncludeAssets`/`PrivateAssets` metadata is retained on the version-less
`PackageReference`.

### Shared props (#3, #5)

`Directory.Build.props` centralizes `Authors`, `Copyright`, `LangVersion=14`, `Nullable=enable`,
`TreatWarningsAsErrors=true`, and `EnforceCodeStyleInBuild=true`. The per-project duplicates of these were
removed (library, CLI, Desktop, tests). Per-project settings stay local: `Version` (library + CLI),
`PackageId`/packaging metadata (library), `AssemblyName`/`IsPackable`/`ImplicitUsings` (CLI),
`AvaloniaUseCompiledBindingsByDefault`/`ImplicitUsings` (Desktop), test-platform props (tests).

### `.editorconfig` (#6)

Enriched from 9 lines (eol/charset only) to a full ruleset: indentation per file type, C# formatting,
`dotnet_`/`csharp_` style preferences, and .NET naming conventions (I-prefixed interfaces, PascalCase
types/members, `_camelCase` private fields — matching the existing code). Opinionated or mixed-usage
rules (e.g. `var`) are `suggestion`/`silent`; a curated set the codebase already satisfies is `warning`
and, with `EnforceCodeStyleInBuild`, genuinely enforced at build (file-scoped namespaces, using
placement, predefined-type keywords, accessibility modifiers, interface/type/member naming).

## Files/modules touched

**Created (3):**
- `global.json` — SDK pin.
- `Directory.Build.props` — shared metadata + build policy.
- `Directory.Packages.props` — Central Package Management.

**Modified:**
- `.editorconfig` — full ruleset (see above).
- `src/Enigma.Cryptography/Enigma.Cryptography.csproj` — dropped centralized metadata + `GeneratePackageOnBuild`; version-less `PackageReference`s.
- `src/Enigma.Cryptography.Cli/…csproj`, `src/Enigma.Cryptography.Desktop/…csproj`, `src/UnitTests/UnitTests.csproj` — dropped centralized metadata; version-less `PackageReference`s.
- `src/Enigma.Cryptography.Desktop/Program.cs` — `sealed class Program` → `internal sealed class Program` (satisfies the new IDE0040 accessibility-modifier rule).
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status → DONE.

**Deleted (2):**
- `src/ConsoleApp1/ConsoleApp1.csproj`, `src/ConsoleApp1/Program.cs`.

## Deviations & follow-ups

- **CI/CD sub-item declined by the user.** `.github/workflows/ci.yml` (build/test/coverage matrix) and
  `release.yml` (pack/sign/publish) were implemented, then **removed at the user's request** — this repo
  intentionally ships no GitHub Actions pipeline. The multi-TFM build matrix, automated test gate,
  coverage gate, and package signing that a pipeline would have provided are therefore **not** in place;
  they can be revisited later if a CI provider is adopted. All the *local* build-hygiene improvements
  (SDK pin, CPM, solution-wide warnings-as-errors, `.editorconfig`, `ConsoleApp1` removal) remain.
- **IDE0005 (remove unnecessary usings) left at `suggestion`, not `warning`.** Build-time IDE0005 requires
  `GenerateDocumentationFile=true`, which the app/test projects don't set (enabling it would demand XML
  doc comments everywhere under warnings-as-errors — out-of-scope churn). The core library (doc file on)
  still gets IDE0005 guidance in-IDE.
- **`global.json` `rollForward: latestFeature`** allows any installed 10.0.1xx SDK (10.0.103 locally),
  balancing reproducibility against not forcing an exact patch. Tighten to `latestPatch`/`disable` if
  stricter pinning is wanted.
- **Line endings (CRLF):** no issues observed; new files are LF and covered by the existing
  `.gitattributes`/`.editorconfig eol=lf`. No action taken (recommendation-only per house policy).

## Build/test evidence

- `dotnet build -c Release` — **Build succeeded, 0 Warning(s), 0 Error(s)** across netstandard2.0 + net8.0
  (core lib), net10.0 (CLI, Desktop, tests), with `TreatWarningsAsErrors` + `EnforceCodeStyleInBuild`
  now active solution-wide. No `.nupkg` is emitted by the plain build (confirms `GeneratePackageOnBuild`
  removal).
- `dotnet build -c Debug` — **Build succeeded, 0 Warning(s), 0 Error(s)** (also exercises the Debug-only
  Desktop diagnostics package path).
- `dotnet test -c Release` — **Passed: 1402, Failed: 0, Skipped: 0**. (The `MTP0001` line is a
  pre-existing test-host advisory, not a compiler warning.)
- CPM verified: `dotnet restore`/build succeed with all versions resolved from `Directory.Packages.props`
  and no `NU1008` (version-on-`PackageReference`) errors.
