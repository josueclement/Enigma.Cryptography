# CODE-REVIEW-001 · PHASE10 — [Medium] Test coverage & quality

## Summary

Closed the test-coverage-and-quality gaps from the review. Four sub-items were applied, one was already
satisfied by an earlier phase, and one was skipped with user approval:

| # | Sub-item | Outcome |
|---|----------|---------|
| 1 | CLI + Desktop entirely untested | **Applied** — two new xUnit v3 projects: `Enigma.Cryptography.Cli.Tests` (34 tests) and `Enigma.Cryptography.Desktop.Tests` (37 tests). |
| 2 | netstandard2.0 runtime never executed | **Skipped (user-approved)** — infeasible here + moot; recorded as a Windows/CI follow-up (see Deviations). |
| 3 | `EncodingExtensions` has no dedicated test | **Already satisfied** — `Extensions/EncodingExtensionsTests.cs` was added in PHASE02. No action. |
| 4 | `GetCsvValues()` boilerplate duplicated across ~20 (actually 30) test classes | **Applied** — shared `Infrastructure/CsvData` helper; 30 vector-driven classes refactored onto it. |
| 5 | Mixed test naming | **Applied** — standardized on `Subject_Scenario_Expectation` across the whole `UnitTests` project. |
| 6 | Slow setup: fresh RSA/ML-DSA/ML-KEM keypairs per guard `[Fact]` | **Applied** — shared `CryptoKeyPairFixture` via `IClassFixture`. |

### Shared CSV helper (#4)

`src/UnitTests/Infrastructure/CsvData.cs` centralizes the "read file, drop header, skip blank lines, split
on commas" boilerplate as `Rows(params string[] pathSegments) → IEnumerable<string[]>`, plus a
`Hex(string) → byte[]` field-decode convenience. Column mapping stays in each test (layouts differ per
vector file), so every `GetCsvValues()` collapsed from a ~12-line `File.ReadAllLines(...).Skip(1).Select(...)`
block with a local `HexService` to a one-liner `CsvData.Rows(...).Select(v => new object[] { ... })`. The
`[MemberData(nameof(GetCsvValues))]` method name was preserved, so theory wiring is untouched. Applied to
all 30 vector-driven classes (BlockCiphers ×13, StreamCiphers ×3, Hash ×5, Hmac ×3, Padding ×3, KDF/PBKDF2,
Otp ×2). Behaviour is identical — the same 1402 theory cases still run and pass.

### Test-name standardization (#5)

Every non-conforming test method now follows `Subject_Scenario_Expectation`. Examples:
`CsvEncryptTest`→`Encrypt_KnownVector_MatchesExpected`, `CsvDecryptTest`→`Decrypt_KnownVector_MatchesExpected`,
Hash `CsvTest`→`Hash_KnownVector_MatchesExpected`, Hmac `CsvTest`→`Compute_KnownVector_MatchesExpected`,
Padding `CsvPadTest`/`CsvUnpadTest`→`Pad_/Unpad_KnownVector_MatchesExpected`, Argon2 `KeyGenerationTest`→
`GenerateKey_KnownVector_MatchesExpected`, plus DataEncoding (`RoundTrip`/`KnownVector`/`EmptyInput`),
PublicKey/PQC (`SignVerify`, `VerifyGoodSignature`, `CheckGoodKey`, …) and the 26 `Extensions` round-trip
methods (`ReadWriteInt32`→`WriteThenRead_Int32_RoundTrips`, …). The OTP tests already conformed and kept
their names. ~72 method renames total across the project.

### Shared keypair fixture (#6)

`src/UnitTests/Validation/CryptoKeyPairFixture.cs` generates a 2048-bit RSA pair, an ML-DSA-44 pair, an
ML-KEM-512 pair, and one self-signed cert **once per test class**; `ArgumentValidationTests` consumes it via
`IClassFixture<CryptoKeyPairFixture>`. Twelve guard `[Fact]`s that previously each regenerated a keypair
(and sometimes a certificate) now reference `_fixture.*`. The guards that legitimately probe generation
(`PublicKey_GenerateKeyPair_NonPositiveKeySize_Throws`) still call the API directly.

### New CLI test project (#1)

`Enigma.Cryptography.Cli.Tests` (34 tests) covers the CLI's deterministic public surface: `CommandValidation`
(`Required`/`RequiredWhen`/`MutuallyExclusive` + message text, `UsageException`), `ExitCodes` constants,
`InputResolver` (`FromText`/`FromEncoded`, file-over-inline precedence, `-`/empty fall-through),
`OutputEncodingParser` (`Parse`/`CreateService`/`Tokens`), and `OutputWriter` (raw-bytes-to-file + the
encoded-stdout branch via serialized `Console.Out` redirection). No `InternalsVisibleTo` needed.

### New Desktop test project (#1)

`Enigma.Cryptography.Desktop.Tests` (37 tests) — the user-chosen **lightweight, no-new-deps** scope. Uses
hand-rolled fakes of the three Carbon UI-service interfaces (`IFileDialogService`, `IInfoBarService`,
`IOverlayService`) — no Moq, no Avalonia.Headless — plus the real (stateless) core crypto factories. Covers
`InputEncodingHelper`, `RsaKeyStore`, headless construction of all 14 `PageViewModelBase`-derived page
ViewModels (asserting `IsBusy == false`), `BlockCipherPageViewModel` computed selectors
(`ShowPadding`/`ShowIv`/`ShowGcmParams` vs `SelectedModeIndex`), and `KeysPageViewModel` status reflecting
the shared `RsaKeyStore`. Runs fully headless (no Avalonia `Application` bootstrapped).

## Files/modules touched

**Created — helpers/fixtures (2):**
- `src/UnitTests/Infrastructure/CsvData.cs`
- `src/UnitTests/Validation/CryptoKeyPairFixture.cs`

**Created — `Enigma.Cryptography.Cli.Tests` project (7):**
- `Enigma.Cryptography.Cli.Tests.csproj`, `CommandValidationTests.cs`, `ExitCodesTests.cs`,
  `CollectionDefinitions.cs`, `Io/InputResolverTests.cs`, `Io/OutputWriterTests.cs`,
  `Io/OutputEncodingParserTests.cs`

**Created — `Enigma.Cryptography.Desktop.Tests` project (8):**
- `Enigma.Cryptography.Desktop.Tests.csproj`, `Fakes/FakeDesktopServices.cs`,
  `Support/PageViewModelFactory.cs`, `Helpers/InputEncodingHelperTests.cs`, `Helpers/RsaKeyStoreTests.cs`,
  `ViewModels/ViewModelConstructionTests.cs`, `ViewModels/BlockCipherPageViewModelTests.cs`,
  `ViewModels/KeysPageViewModelTests.cs`

**Modified — existing tests:**
- 30 vector-driven classes refactored onto `CsvData` (+ method renames): `BlockCiphers/*` (13),
  `StreamCiphers/*` (3), `Hash/*` (5), `Hmac/*` (3), `Padding/*` (3), `KDF/Pbkdf2ServiceTests.cs`, `Otp/*` (2).
- Rename-only: `KDF/Argon2IdTests.cs`, `DataEncoding/*` (3), `PublicKey/RsaServiceTests.cs`,
  `PQC/MLDsaTests.cs`, `PQC/MLKemTests.cs`, `Extensions/StreamExtensions*Tests.cs` (9).
- `src/UnitTests/Validation/ArgumentValidationTests.cs` — `IClassFixture` wiring + 12 guards reuse the fixture.

**Modified — solution/docs:**
- `Enigma.Cryptography.slnx` — registered the two new test projects.
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — PHASE10 status → DONE.

## Deviations & follow-ups

- **netstandard2.0 / net48 execution leg skipped (user-approved).** It cannot run in this environment (no
  .NET Framework / Mono — only dotnet SDKs 8/9/10), netstandard2.0 is not a runnable TFM, and the
  `Encoding.Default` divergence it targeted is a **runtime-only** .NET-Framework behavior (unobservable
  under .NET Core) that PHASE02 already neutralized by defaulting to UTF-8. The multi-TFM CI matrix that
  would host such a leg was declined in PHASE09. **Follow-up:** add a Windows/CI leg (net48 + netstandard2.0)
  if a CI provider is later adopted.
- **`EncodingExtensions` sub-item was pre-satisfied** by PHASE02's `EncodingExtensionsTests.cs`; no new test
  was added for it here.
- **Desktop scope is deliberately "lightweight, no new deps."** Async overlay/command happy-paths
  (`RunBusyAsync`/`RunCancellableAsync`) instantiate Avalonia controls and are therefore **not** exercised;
  covering them would require adding `Avalonia.Headless.XUnit` (and likely a mocking library). Follow-up if
  deeper Desktop coverage is wanted. `MainWindowViewModel` (needs navigation/dialog UI services) and
  `HomePageViewModel` (not a `PageViewModelBase`) are excluded from the construction sweep.
- **`dotnet test` runtime resolution.** The test apphosts require `DOTNET_ROOT=/home/jo/.dotnet` (the SDK is
  not at the default `/usr/share/dotnet`); this is a local-environment setting, not a project change.
- **`.editorconfig dotnet_sort_system_directives_first=true` is not build-enforced.** New/edited files keep
  the pre-existing `Enigma.*`/`Org.*`-before-`System.*` ordering (consistent with the rest of the suite,
  which builds clean); no churn taken.
- **Line endings (CRLF):** no issues observed; new files are LF under the existing `.gitattributes` /
  `.editorconfig eol=lf`. No action (recommendation-only per house policy).

## Build/test evidence

- `dotnet build -c Release` — **Build succeeded, 0 Warning(s), 0 Error(s)** across all 6 projects
  (core lib netstandard2.0 + net8.0; CLI, Desktop, and the three test projects on net10.0), with
  `TreatWarningsAsErrors` + `EnforceCodeStyleInBuild` active solution-wide.
- `dotnet test -c Release --no-build` — **all green, 0 failed:**
  - `UnitTests` — Passed: 1402
  - `Enigma.Cryptography.Cli.Tests` — Passed: 34
  - `Enigma.Cryptography.Desktop.Tests` — Passed: 37
  - **Total: 1473 passed, 0 failed, 0 skipped.**
  (The `MTP0001` line is a pre-existing test-host advisory, not a compiler warning.)
