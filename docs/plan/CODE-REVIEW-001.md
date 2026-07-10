# CODE-REVIEW-001 — Full-solution code review

## Objective

Capture the findings of a full code review of the Enigma.Cryptography solution (core library v4.4.0 +
CLI `enigma-crypto` + Avalonia Desktop app + UnitTests + build/docs) as a tracked, fixable work item.
Each finding is a **phase**, ordered highest-severity first. This file is the durable contract a later
`/build CODE-REVIEW-001` consumes; the review analysis is complete, the fixes are not yet implemented.

## Scope & parameters

- **Scope reviewed:** whole solution — core library, CLI, Desktop, tests, build config, docs.
- **Dimensions:** correctness & security · consistency & design · performance & resources · tests & docs.
- **Depth:** Focused (Critical/High, high-confidence) + a dedicated consistency section + weak crypto
  *defaults* reported as security findings.
- **Severity summary:** 0 Critical · 3 High (PHASE01–03) · 7 Medium (PHASE04–10) · 2 Low (PHASE11–12).
- **Tags:** `[additive]` = adds a new option (safe, feature-like); `[behavioral]` = changes an existing
  default/behavior (may be a breaking change). Additive-hardening phases may be split into a separate
  `FEATURE` at build time instead of being applied here.

## Definition of Done (per phase)

Standard `dev-workflow` DoD applies when each phase is built: full build clean (zero warnings), entire
test suite green including any new tests the phase adds, roadmap + this plan updated, and a
`docs/done/CODE-REVIEW-001-PHASENN.md` completion record written.

---

## PHASE01 — [High] Desktop: bound state mutated off the UI thread `[behavioral]`

**Status:** DONE

**Finding.** Several Desktop async load/import paths mutate ViewModel-bound (`ObservableObject`)
state *inside* `Task.Run`, i.e. on a worker thread, rather than after awaiting it on the UI thread.
- `src/Enigma.Cryptography.Desktop/ViewModels/KeysPageViewModel.cs` — `LoadPublicKeyAsync` (~177) and
  `LoadPrivateKeyAsync` (~232) call `_keyStore.SetPublicKey` / `SetPrivateKey` from within `Task.Run`;
  `RsaKeyStore.Changed` handlers (`KeysPageViewModel.UpdateKeyStatus`, `RsaPageViewModel.UpdateKeyStatus`)
  then set observable properties off the UI thread.
- `src/Enigma.Cryptography.Desktop/ViewModels/PqcPageViewModel.cs` — `LoadDsaPublicKeyAsync` /
  `LoadDsaPrivateKeyAsync` / `LoadKemPublicKeyAsync` / `LoadKemPrivateKeyAsync` (~205–281, ~456–532)
  call `UpdateXxxKeyStatus()` inside `Task.Run`.
- `src/Enigma.Cryptography.Desktop/ViewModels/X509PageViewModel.cs` — `LoadCertificatePemAsync` /
  `LoadCertificateDerAsync` (~311–347) and `ImportPfxAsync` (~383–405) set bound state inside `Task.Run`.

Correct counter-examples already exist (`X509PageViewModel.GenerateSelfSignedAsync`,
`PqcPageViewModel.GenerateDsaKeyPairAsync`, `BlockCipherPageViewModel.RunAsync`) — they assign after the
`await`.

**Recommended fix.** Have each `Task.Run` body *return* the loaded value and assign bound state after
`await` (on the UI thread), or marshal the writes via `Dispatcher.UIThread.Post`/`InvokeAsync`. Apply
the same pattern consistently across all three ViewModels.

---

## PHASE02 — [High] `Encoding.Default` diverges across target frameworks `[behavioral]`

**Status:** DONE

**Finding.** `src/Enigma.Cryptography/Extensions/EncodingExtensions.cs:14` sets
`DefaultEncoding = Encoding.Default`, and `GetString()` (:49) / `GetBytes()` (:100) fall back to it when
no encoding is passed. `Encoding.Default` resolves to **UTF-8 on net8.0** but to the **system ANSI
codepage on netstandard2.0** (running on .NET Framework). The same call therefore produces different
bytes/strings depending on the consuming runtime — a real correctness/security trap in a crypto library.
Compounded by PHASE10: no test ever executes the netstandard2.0 build (tests run net10.0 → net8.0), so
the divergence is invisible to the suite.

**Recommended fix.** Default to `Encoding.UTF8` (consistent across TFMs), or require the encoding
argument explicitly. Add unit tests for these extensions. Ideally add a netstandard2.0/net48 execution
leg (or at minimum document the change and the historical divergence in RELEASENOTES). Treat the default
change as potentially breaking for existing netstandard2.0 consumers.

---

## PHASE03 — [High] RSA encryption offers only PKCS#1 v1.5 (no OAEP) `[additive]`

**Status:** DONE — added `CreateRsaOaepService(RsaOaepHash, signerAlgorithm)` + `RsaOaepHash` enum;
PKCS#1 `CreateRsaService` left intact. See `docs/done/CODE-REVIEW-001-PHASE03.md`.

**Finding.** `src/Enigma.Cryptography/PublicKey/PublicKeyServiceFactory.cs:23` builds RSA encryption as
`new Pkcs1Encoding(new RsaEngine())`. Only PKCS#1 v1.5 padding is available; no OAEP option is exposed.
PKCS#1 v1.5 is padding-oracle-prone; OAEP is the modern recommendation.

**Recommended fix.** Expose an OAEP-based factory method / service variant (e.g.
`CreateRsaOaepService(...)` with selectable OAEP hash), leaving the existing PKCS#1 API for
compatibility. Additive — could alternatively be tracked as its own `FEATURE`.

---

## PHASE04 — [Medium] PBKDF2 hardwired to HMAC-SHA1 PRF `[additive]`

**Status:** DONE — added selectable PRF via a `Pbkdf2Prf { HmacSha1, HmacSha256, HmacSha384, HmacSha512 }`
enum and an optional `prf` parameter on `GenerateKey` (default `HmacSha1`, behavior unchanged). See
`docs/done/CODE-REVIEW-001-PHASE04.md`.

**Finding.** `src/Enigma.Cryptography/KDF/Pbkdf2Service.cs:32` uses BouncyCastle's
`Pkcs5S2ParametersGenerator` with its default PRF (HMAC-SHA1); the XML doc confirms SHA-1 is the default.
No way to select the PRF digest. PBKDF2-HMAC-SHA1 is not broken, but modern practice prefers SHA-256+.

**Recommended fix.** Allow PRF/digest selection (overload or parameter), recommending SHA-256 going
forward. Keeping SHA-1 as the current default is additive; changing the default would be `[behavioral]`.

---

## PHASE05 — [Medium] X.509 validation: revocation off + over-broad exception swallowing `[behavioral]`

**Status:** DONE — `ValidateChain` gained an optional `IEnumerable<X509Crl>? crls = null` (supplied → revocation
on + CRLs checked; null/empty → unchanged), the no-revocation-by-default limitation is documented, and the
two bare `catch {}` in `X509Utils` were narrowed (`IsCurrentlyValid` → `CertificateExpired/NotYetValidException`;
`ExtractSubjectAlternativeNames` → `IOException`/`ArgumentException`/`InvalidOperationException`). See
`docs/done/CODE-REVIEW-001-PHASE05.md`.

**Finding.**
- `src/Enigma.Cryptography/X509/X509CertificateService.cs:151` — `IsRevocationEnabled = false`: chain
  validation performs no CRL/OCSP revocation checking, and this limitation is undocumented.
- `src/Enigma.Cryptography/Utils/X509Utils.cs` — bare `catch {}` swallows *all* exceptions in
  `ExtractSubjectAlternativeNames` (:216, returns empty list) and `IsCurrentlyValid` (:236, returns
  false), hiding malformed-certificate / parse errors. Contrast with the good narrow catch of
  `PkixCertPathValidatorException` in `X509CertificateService.ValidateChain` (:160).

**Recommended fix.** Document the no-revocation limitation (optionally expose a flag to enable it).
Narrow the two `catch {}` blocks to the specific expected exception types so genuine errors surface.

---

## PHASE06 — [Medium] Signature-algorithm magic-string inconsistency `[behavioral]`

**Status:** DONE — introduced `Enigma.Cryptography.SignatureAlgorithms` (public constants
`Sha1WithRsa`/`Sha256WithRsa`/`Sha384WithRsa`/`Sha512WithRsa`), canonical lower-case-`with` casing
(JCA/BouncyCastle standard names). All signer-algorithm magic strings across the library, CLI, Desktop,
and the two X.509 tests now reference these constants; the X.509 side's former `WithRSA` casing is
normalized (functionally identical — BouncyCastle resolves case-insensitively). See
`docs/done/CODE-REVIEW-001-PHASE06.md`.

**Finding.** The signer-algorithm string is cased two ways across the solution:
- `"SHA256withRSA"` — `PublicKey/PublicKeyServiceFactory.cs:21`, `Cli/.../RsaCommand.cs:~278`,
  `Desktop/.../RsaPageViewModel.cs:~239`.
- `"SHA256WithRSA"` — `Cli/.../CertCommand.cs:~507`, `Desktop/.../X509PageViewModel.cs:~616`,
  `X509/X509CertificateServiceFactory`.

BouncyCastle's lookup is case-insensitive so both work, but it is an internal inconsistency and a
scattered magic-string cluster.

**Recommended fix.** Introduce a single shared constant/enum for signer algorithms with canonical casing
and reference it everywhere. Internal-only change.

---

## PHASE07 — [Medium] Argument-validation gaps `[behavioral]`

**Status:** DONE — factory-delegate null-checks added across all service constructors that lacked them
(BlockCipher/StreamCipher/Hash + PublicKey ×3, ML-DSA, ML-KEM); range checks on
`PublicKeyService.GenerateKeyPair(keySize)` and Argon2 `iterations`/`parallelism`/`memoryPowOfTwo`;
GCM MAC size validated by a shared `GcmMacSize` helper — library `CreateGcmParameters` throws
`ArgumentException`, CLI throws `UsageException` fail-fast, Desktop rejects instead of coercing to 128.
See `docs/done/CODE-REVIEW-001-PHASE07.md`.

**Finding.**
- GCM MAC size: unvalidated in the CLI (`Cli/.../Commands/BlockCipherCommand.cs`), and silently coerced
  to 128 for non-positive input in the Desktop (`Desktop/.../BlockCipherPageViewModel.cs:~231`).
- Missing constructor null-check on the factory delegate: `BlockCiphers/BlockCipherService.cs:26`,
  `StreamCiphers/StreamCipherService.cs:26`, `Hash/HashService.cs:24` — a null factory surfaces later as
  an NRE. Peers such as `HmacService` do validate.
- Unvalidated inputs: `PublicKey/PublicKeyService.GenerateKeyPair(keySize)`, the PQC `GenerateKeyPair`,
  and `KDF/Argon2Service.GenerateKey` (`iterations`, `parallelism`, `memoryPowOfTwo` forwarded raw).

**Recommended fix.** Validate consistently — `ArgumentNullException` for null delegates,
`ArgumentException`/range checks for sizes and GCM MAC size (reject rather than silently coerce).

---

## PHASE08 — [Medium] Consistency & conventions

**Status:** DONE — applied #1 (new `IEncodingServiceFactory`/`EncodingServiceFactory`), #2 (factory-method
renames: ML-KEM `CreateKemNNN`→`CreateKemNNNService`, OTP `Create`→`CreateHotpService`/`CreateTotpService`,
X.509 `CreateService`→`CreateX509CertificateService`), #3 (`sealed` on all 34 concrete service/factory classes
+ `PemPasswordFinder`), #5 (`4096`→ public `CryptoDefaults.StreamBufferSize`), #6 (Argon2 raw `int`
variant/version → `Argon2Variant`/`Argon2Version` enums), #7 (removed the dead, built-in-shadowed
`WriteByte(byte)`/`ReadByte()` stream extensions). **Skipped** #4 (constructor-style unification — pure churn,
and primary ctors conflict with PHASE07's validated ctors) and **deferred** #8 (DI `AddEnigmaCryptography()` —
would add a new dependency to the core lib; recorded as a proposed follow-up FEATURE). #2/#3/#6 are breaking
public-API changes; #1/#5 are additive; #7 removes shadowed dead code. See
`docs/done/CODE-REVIEW-001-PHASE08.md`.

**Finding** (the explicit "is everything consistent" ask; mostly Medium/Low, grouped):
- **DataEncoding has no factory.** `Base64Service`/`HexService`/`Base32Service` implement
  `IEncodingService` but there is no `IEncodingServiceFactory` — unlike every other module. They are
  `new`'d directly (`Extensions/EncodingExtensions.cs:11-13`, `Otp/OtpProvisioning.cs:23`).
- **Factory-method naming inconsistent:** `PQC/MLKemServiceFactory.CreateKem512()` vs sibling
  `PQC/MLDsaServiceFactory.CreateDsa44Service()`; `X509CertificateServiceFactory.CreateService()`;
  Otp factories `Create()`.
- **`sealed` not used** on the 34 service/factory classes (none designed for inheritance).
- **Mixed constructor styles:** primary constructors (`PaddingService`, `PublicKeyService`, `MLDsaService`,
  `MLKemService`) vs classic (`BlockCipherService`, `StreamCipherService`, `HashService`, `HmacService`,
  `HotpService`, `TotpService`).
- **`4096` buffer-size magic number** duplicated across ~10 files (implementations + interface defaults);
  no shared constant.
- **Argon2 `variant`/`version` as raw ints** `0x02`/`0x13` (`KDF/Argon2Service.cs:26-27`) rather than enums.
- **Shadowed stream extensions:** `Extensions/StreamExtensions.Bytes.cs` — `WriteByte(byte)` (:22) and
  `ReadByte()` (:38) are shadowed by `System.IO.Stream`'s built-in instance methods (overload resolution
  binds to the built-ins), so the extensions are dead/misleading (the `ReadByte` extension even returns
  `byte`, not the built-in's `int`).
- **No `Microsoft.Extensions.DependencyInjection` integration** — no `AddEnigmaCryptography()` /
  `IServiceCollection` extension; consumers wire factories manually.

**Recommended fix.** Add the missing `DataEncoding` factory (or explicitly document the exception);
standardize factory-method naming; decide and apply a `sealed` policy; pick one constructor style;
extract shared constants; replace Argon2 raw ints with enums; drop or rename the shadowing extensions;
optionally ship a DI registration extension. Triage each sub-item at build time.

---

## PHASE09 — [Medium] Build & process hygiene

**Status:** DONE — added `global.json` (SDK 10.0.100, rollForward latestFeature); introduced
`Directory.Build.props` (shared Authors/Copyright/LangVersion/Nullable + solution-wide
`TreatWarningsAsErrors` and `EnforceCodeStyleInBuild`) and `Directory.Packages.props` (Central Package
Management — all `PackageReference` versions centralized); deleted `src/ConsoleApp1`; removed the
library's `GeneratePackageOnBuild` (packaging is now explicit via `dotnet pack`); enriched `.editorconfig`
(naming conventions + C# style/formatting, warning-level subset enforced at build). **Deviations:** the
**CI/CD sub-item was declined by the user** — GitHub Actions workflows were implemented then removed at
the user's request, so this repo ships no pipeline (and thus no CI build matrix / test gate / coverage
gate / package signing); IDE0005 kept at `suggestion` (build-time IDE0005 needs `GenerateDocumentationFile`
the apps/tests don't set). One code change: `Desktop/Program.cs` `sealed class` → `internal sealed class`
(new IDE0040 rule). See `docs/done/CODE-REVIEW-001-PHASE09.md`.

**Finding.**
- **No CI/CD** (no `.github/`, no pipeline anywhere): no multi-TFM build matrix (which would also
  exercise the netstandard2.0 target), no automated test/coverage gate, no package signing. The single
  biggest process gap for a NuGet-published crypto library. `GeneratePackageOnBuild=true` packs on every
  local build rather than in a controlled release pipeline.
- **No `global.json`** pinning the required .NET 10 SDK, despite LangVersion 14 / C# 14 `extension`
  members and net10.0 TFMs — non-reproducible builds across SDK versions.
- **No `Directory.Build.props` / `Directory.Packages.props`** (no Central Package Management): shared
  metadata (Authors, Copyright, LangVersion, Nullable) and package versions are duplicated across csproj
  (e.g. Avalonia `12.0.5` ×5) — version-drift risk.
- **Leftover `src/ConsoleApp1`** scratch project — git-tracked, references the core library, empty `Main`,
  excluded from the solution. Remove it.
- **Warnings-as-errors inconsistency:** `TreatWarningsAsErrors=true` on the CLI + Desktop but **not** on
  the shipping core library or the test project.
- **Thin `.editorconfig`** — only end-of-line/charset rules; no analyzer severities, naming, or style
  rules behind the warnings-as-errors policy.

**Recommended fix.** Add a CI workflow (build matrix incl. netstandard2.0, `dotnet test`, coverage gate,
pack/sign on release); add `global.json`; introduce `Directory.Build.props` + `Directory.Packages.props`;
delete `ConsoleApp1`; apply `TreatWarningsAsErrors` to the library + tests; enrich `.editorconfig`.

---

## PHASE10 — [Medium] Test coverage & quality

**Status:** DONE — added a shared `Infrastructure/CsvData` test helper and refactored the 30 vector-driven
test classes off their copy-pasted `File.ReadAllLines`/hex-decode boilerplate; standardized test-method
names on `Subject_Scenario_Expectation` across the whole `UnitTests` project (the CSV theories plus 41
further methods in DataEncoding/PublicKey/PQC/Extensions); hoisted the expensive RSA-2048/ML-DSA/ML-KEM key
pairs + a self-signed cert into a shared `CryptoKeyPairFixture` (`IClassFixture`) for the
argument-validation guards; and added two new xUnit v3 projects — `Enigma.Cryptography.Cli.Tests` (34 tests:
`InputResolver`/`OutputWriter`/`OutputEncodingParser`/`CommandValidation`/`ExitCodes`) and
`Enigma.Cryptography.Desktop.Tests` (37 lightweight headless tests: `InputEncodingHelper`, `RsaKeyStore`,
construction of all 14 page ViewModels, `BlockCipher` computed props, `Keys` status) — both wired into the
solution. Full suite: **1473** tests green (1402 + 34 + 37); solution build clean (0 warnings).
**Deviations:** the **netstandard2.0/net48 execution leg was skipped** (user-approved) — it cannot run in
this environment (no .NET Framework/Mono), the `Encoding.Default` divergence it targeted is a runtime-only
.NET-Framework behavior already fixed to UTF-8 in PHASE02, and the CI matrix that would host it was declined
in PHASE09; recorded as a follow-up needing a Windows/CI leg. **`EncodingExtensions` already had a dedicated
test** (added in PHASE02), so that sub-item was pre-satisfied. Desktop coverage is the user-chosen
"lightweight, no new deps" scope (hand-rolled Carbon service fakes; no Moq / Avalonia.Headless), so the
async overlay/command happy-paths that build Avalonia controls are not exercised. See
`docs/done/CODE-REVIEW-001-PHASE10.md`.

**Finding.**
- **CLI and Desktop are entirely untested** — the test project references only the core library. CLI I/O
  precedence (`Io/InputResolver`), exit codes (`ExitCodes`), and validation (`CommandValidation`) are
  unverified; Desktop ViewModels (testable) have no tests.
- **netstandard2.0 runtime never executed** (tests target net10.0 → net8.0) — ties directly to PHASE02.
- `Extensions/EncodingExtensions.cs` (new C# 14 `extension` syntax + `Encoding.Default`) has no dedicated
  test — exactly the code that most needs one.
- **Duplication:** `GetCsvValues()` CSV-load + hex-decode boilerplate is copy-pasted across ~20 test
  classes; an `Infrastructure/` folder exists but holds no shared CSV/theory-data helper.
- **Mixed test naming:** `CsvTest`/`CsvEncryptTest` vs `Subject_Scenario_Expectation`
  (`Twofish_Cbc_RoundTrip`, `RandomUtils_ZeroSize_Throws`).
- **Slow setup:** `Validation/ArgumentValidationTests` generates fresh RSA-2048 / ML-DSA / ML-KEM
  keypairs inside individual guard `[Fact]`s.

**Recommended fix.** Add a test project (or projects) for the CLI and Desktop ViewModels; add a
netstandard2.0/net48 execution leg; test `EncodingExtensions`; extract a shared CSV theory-data helper;
standardize on `Subject_Scenario_Expectation`; hoist expensive keypair generation into shared fixtures.

---

## PHASE11 — [Low] App duplication (cost of the deliberate "no shared layer")

**Status:** ABANDONED — the CLI/Desktop duplication is a deliberate "no shared layer" design tradeoff:
the two apps intentionally dogfood the in-development API independently (per CLAUDE.md), so extracting
the shared helpers is not worth the coupling it would introduce. No replacement item. The original
finding is retained below for the record.

**Finding.** The intentional "no shared Tools layer" between CLI and Desktop has a concrete duplication
cost:
- `DescribeCertificate` / `FormatKeyUsage` / `KeyUsageNames` are byte-for-byte identical in
  `Cli/.../CertCommand.cs:~729-768` and `Desktop/.../X509PageViewModel.cs:~652-691`.
- `Cli/.../RsaMessageIo.cs` ≈ `Cli/.../PqcMessageIo.cs`; `ResolveSignatureAsync` / `SignatureEncodings`
  duplicated between `RsaCommand` and `MlDsaCommand`.
- PEM key I/O plumbing triplicated: `Cli/.../PqcKeyIo.cs`, a private copy in `RsaCommand.cs:~285-355`, and
  again in `CertCommand.cs:~613-723`.
- `PercentProgress` copied verbatim in `Desktop/.../Helpers/CipherIo.cs` and `Helpers/DigestIo.cs`.

**Recommended fix.** Extract small shared helpers (signature-algorithm mapping, PEM key I/O, certificate
description, `PercentProgress`) — either a thin shared internal file per app or a minimal shared project —
without abandoning the deliberate no-heavy-layer design.

---

## PHASE12 — [Low] Docs & metadata

**Status:** ABANDONED — docs/metadata polish deprioritized; the low-severity cleanups below
(SECURITY.md, the v4.3.0 release-notes gap, stripping internal planning IDs from shipped XML docs,
CONTRIBUTING/Desktop README, the SPDX license expression, gitignoring `settings.local.json`) are
not worth tracking as a review finding right now. No replacement item. The original finding is
retained below for the record.

**Finding.**
- **No `SECURITY.md`** — no vulnerability-disclosure policy, notable for a cryptography library.
- `RELEASENOTES.md` **skips v4.3.0** (jumps 4.4.0 → 4.2.0); changelog incomplete.
- **Internal planning IDs leak into shipping docs:** XML-doc comments across CLI commands contain
  "FEATURE-002/003 plan", "PHASE01", "scaffolding phase's smoke test" (`RandCommand.cs`).
- No `CONTRIBUTING.md`; no README for the Desktop project (the CLI has one).
- License uses `PackageLicenseFile` (reworded MIT, no "MIT License" heading) rather than SPDX
  `PackageLicenseExpression = MIT` — automated scanners may misclassify.
- `.claude/settings.local.json` is git-tracked (local settings are normally gitignored).

**Recommended fix.** Add `SECURITY.md`; backfill the v4.3.0 release notes; strip internal planning IDs
from shipped XML docs; add `CONTRIBUTING.md` and a Desktop README; switch to SPDX
`PackageLicenseExpression`; gitignore `settings.local.json`.

---

## Notes

- **Line endings (CRLF):** already normalized via `.gitattributes` (FEATURE-004) + `.editorconfig
  eol=lf`; no action needed.
- Findings verified directly in source during review: `EncodingExtensions.cs:14`,
  `PublicKeyServiceFactory.cs:23`, `Pbkdf2Service.cs:32`, `StreamExtensions.Bytes.cs:22/38`,
  `X509Utils.cs:216/236`, `KeysPageViewModel.cs:177/232`, `BlockCipherService.cs:26`. Line numbers marked
  `~` are approximate (from exploration) and should be re-confirmed when building the phase.
