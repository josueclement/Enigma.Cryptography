# CODE-REVIEW-001 · PHASE08 — [Medium] Consistency & conventions

## Summary

Addressed the "is everything consistent?" grab-bag from the review. Six of the eight sub-items were
applied; one was skipped and one deferred (both by explicit decision at build time — this phase's plan
says "triage each sub-item at build time"):

| # | Sub-item | Outcome |
|---|----------|---------|
| 1 | DataEncoding has no factory | **Applied** — added `IEncodingServiceFactory` + `EncodingServiceFactory` (additive). |
| 2 | Factory-method naming inconsistent | **Applied** (breaking) — standardized on `Create<Thing>Service()`. |
| 3 | `sealed` not used | **Applied** (breaking) — sealed all 34 concrete service/factory classes + `PemPasswordFinder`. |
| 4 | Mixed constructor styles | **Skipped** — pure churn; primary ctors conflict with PHASE07's validated ctors. |
| 5 | `4096` buffer-size magic number | **Applied** (additive) — extracted `CryptoDefaults.StreamBufferSize`. |
| 6 | Argon2 `variant`/`version` as raw ints | **Applied** (breaking) — replaced with `Argon2Variant`/`Argon2Version` enums. |
| 7 | Shadowed stream extensions | **Applied** — removed the dead built-in-shadowed `WriteByte(byte)`/`ReadByte()`. |
| 8 | No M.E.DI integration | **Deferred** — would add a new core dependency; proposed as a follow-up FEATURE. |

### Rename scheme (#2)

- ML-KEM: `CreateKem512/768/1024()` → `CreateKem512Service/CreateKem768Service/CreateKem1024Service()`
  (now matches the sibling ML-DSA `CreateDsaNNNService()` naming).
- OTP: `IHotpServiceFactory.Create(...)` → `CreateHotpService(...)`; `ITotpServiceFactory.Create(...)` →
  `CreateTotpService(...)`.
- X.509: `IX509CertificateServiceFactory.CreateService(...)` → `CreateX509CertificateService(...)`
  (matches `CreatePbkdf2Service`/`CreateArgon2Service` single-product-factory naming).
- ML-DSA (`CreateDsaNNNService`), Padding/BlockCipher/Hash/Hmac/StreamCipher factory names were already
  consistent and left unchanged. The CLI's unrelated `OutputEncodingParser.CreateService(...)` was **not**
  touched (different type).

### Enum scheme (#6)

`Argon2Variant { Argon2d=0x00, Argon2i=0x01, Argon2id=0x02 }` and
`Argon2Version { Version10=0x10, Version13=0x13 }` — underlying values match BouncyCastle's constants, so
the impl just casts `(int)`. Defaults (`Argon2id` / `Version13`) preserve the previous runtime behavior.

## Files/modules touched

**Created (6):**
- `src/Enigma.Cryptography/CryptoDefaults.cs` — public `StreamBufferSize = 4096` constant (#5).
- `src/Enigma.Cryptography/DataEncoding/IEncodingServiceFactory.cs` + `EncodingServiceFactory.cs` (#1).
- `src/Enigma.Cryptography/KDF/Argon2Variant.cs` + `Argon2Version.cs` (#6).
- `src/UnitTests/DataEncoding/EncodingServiceFactoryTests.cs` — tests the new factory (#1).

**Modified — core library:**
- `Extensions/StreamExtensions.Bytes.cs` — removed shadowed `WriteByte(byte)`/`ReadByte()`; left an
  explanatory comment; async + multi-byte variants retained (#7).
- `KDF/IArgon2Service.cs`, `KDF/Argon2Service.cs` — enum parameters (#6).
- 34 `*Service`/`*Factory` classes + `PemPasswordFinder` — `sealed` (#3).
- 12 stream-based service/factory files (BlockCiphers, Hash, Hmac, StreamCiphers) — `= 4096` →
  `= CryptoDefaults.StreamBufferSize` in default parameter values (#5).
- ML-KEM / OTP / X.509 factory interfaces + impls — renamed methods (#2).

**Modified — CLI / Desktop / tests (call-site updates for #2 and #6):**
- CLI: `CertCommand`, `HotpCommand`, `TotpCommand`, `MlKemCommand`, `KdfCommand`.
- Desktop: `KdfPageViewModel`, `OtpPageViewModel`, `PqcPageViewModel`, `X509PageViewModel`.
- Tests: `Otp/HotpTests`, `Otp/TotpTests`, `PQC/MLKemTests`, `PQC/MLKemKeyPairTests`,
  `Validation/ArgumentValidationTests`, all 7 `X509/*` tests; removed the now-vacuous sync
  `ReadWriteByte` test from `Extensions/StreamExtensionsBytesTests`.

**Modified — docs:**
- `README.md` — updated 5 usage examples broken by the #2 renames (packed into the NuGet package, so it
  must stay correct).
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status → DONE.

## Deviations & follow-ups

- **Breaking public-API changes** (#2 renames, #3 sealing, #6 Argon2 enum signature). Chosen deliberately
  ("Full" scope) with the user at build time on the pre-1.0-style v4.4.0 line. All in-repo callers
  (CLI/Desktop/tests) were updated; external consumers must recompile/adjust. Should be called out in
  `RELEASENOTES.md` (see freshness sweep) and warrants a version bump when released.
- **#8 DI integration deferred** — recommend a new `FEATURE` (proposed *"AddEnigmaCryptography() DI
  integration"*): add `Microsoft.Extensions.DependencyInjection.Abstractions` to the core library and an
  `IServiceCollection` extension registering all `IXxxServiceFactory` implementations. Not created as a
  roadmap row here (it needs its own `/interview` plan).
- **#4 skipped** — constructor-style unification is cosmetic churn, and "primary constructors everywhere"
  is impossible where PHASE07 added validation logic; "classic everywhere" is churn with no user benefit.
- **`EncodingServiceFactory` and the static helpers** — `EncodingExtensions`/`OtpProvisioning` still
  `new` the encoders directly (private statics); the new factory is for external consumers, so those
  internal usages were intentionally left as-is.
- **Line endings (CRLF):** no issues observed; the diff is small, balanced hunks with no whole-file
  churn. No action taken (per house policy, recommendation-only).

## Build/test evidence

- `dotnet build` — **Build succeeded, 0 Warning(s), 0 Error(s)** (netstandard2.0 + net8.0 core lib, CLI,
  Desktop, tests all compiled). The zero-warning result confirms no broken XML-doc `cref`s from the
  renames and no unused-code warnings from the removals.
- `dotnet test` — **Passed: 1402, Failed: 0, Skipped: 0**. (A pre-existing `MTP0001` test-platform
  advisory is emitted by the test host and is unrelated to this change.)
- Verified by grep that no old factory-method names remain in code and that `= 4096` survives only in the
  `CryptoDefaults` definition.
