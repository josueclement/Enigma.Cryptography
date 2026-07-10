# CODE-REVIEW-001 — PHASE07 — [Medium] Argument-validation gaps

## Summary

Closed the argument-validation gaps the review found: constructors now reject null factory
delegates instead of NRE-ing later, numeric size parameters are range-checked, and the GCM
authentication-tag size is validated against one shared rule instead of being passed through
unchecked (CLI) or silently coerced to 128 (Desktop). All changes are `[behavioral]` in the sense
that previously-accepted bad input now fails fast with a clear exception/message; no valid call
changes behavior.

Two scope decisions were confirmed with the user before building (both taken to the broader option):
1. **Null-delegate breadth** — apply the null-check to *every* service factory delegate that lacked
   one, not only the three named in the finding.
2. **GCM validation location** — put the range check in the library (single source of truth,
   unit-testable) in addition to the CLI and Desktop.

## Changes

### Constructor factory-delegate null-checks (`ArgumentNullException`)
Matched the existing `HmacService` pattern (`x ?? throw new ArgumentNullException(nameof(x))`).
- `BlockCiphers/BlockCipherService.cs` — `cipherFactory`.
- `StreamCiphers/StreamCipherService.cs` — `cipherFactory`.
- `Hash/HashService.cs` — `digestFactory`.
- `PublicKey/PublicKeyService.cs` — `cipherFactory`, `keyPairGeneratorFactory`, `signerFactory`
  (primary-constructor params promoted to null-checked backing fields; method bodies now reference
  the fields).
- `PQC/MLDsaService.cs`, `PQC/MLKemService.cs` — `parametersFactory` (same backing-field promotion).
  This is what guards the parameterless PQC `GenerateKeyPair` the finding called out — its only
  guardable input is the factory delegate.

### Numeric range-checks (`ArgumentException`)
- `PublicKey/PublicKeyService.cs` — `GenerateKeyPair(keySize)` rejects `keySize <= 0`.
- `KDF/Argon2Service.cs` — `GenerateKey` rejects non-positive `iterations`, `parallelism`,
  `memoryPowOfTwo` (in addition to the pre-existing `size` check).

### GCM MAC size validation
- **New** `BlockCiphers/GcmMacSize.cs` — public static helper: `MinBits` (32), `MaxBits` (128),
  `RangeDescription`, and `IsValid(bits)` (multiple of 8 within [32,128] — the range BouncyCastle's
  GCM mode accepts). Single source of truth shared by all three layers.
- `BlockCiphers/BlockCipherParametersFactory.cs` — both `CreateGcmParameters` overloads throw
  `ArgumentException` on an invalid `macSize`.
- `Cli/Commands/BlockCipherCommand.cs` — fail-fast `UsageException` (mapped to `ExitCodes.Error`)
  before any I/O when `--mac-size` is invalid in GCM mode.
- `Desktop/ViewModels/BlockCipherPageViewModel.cs` — removed the silent coercion of non-positive
  input to 128; `ValidateInputs` now sets a new `GcmMacSizeHasError` flag and the run is blocked with
  a specific warning (`GcmMacSize.RangeDescription`) instead.

### Documentation
- Added `<exception>` XML docs on the edited constructors and on the affected interface members
  (`IPublicKeyService.GenerateKeyPair`, `IArgon2Service.GenerateKey`,
  `IBlockCipherParametersFactory.CreateGcmParameters` ×2) so `<inheritdoc/>` surfaces them.

### Tests — `UnitTests/Validation/ArgumentValidationTests.cs`
Added 19 cases (naming follows the file's `Subject_Scenario_Expectation` convention):
- Null-delegate constructor guards for BlockCipher / StreamCipher / Hash / PublicKey / ML-DSA / ML-KEM.
- `PublicKey_GenerateKeyPair_NonPositiveKeySize_Throws` (0, -1).
- Argon2 non-positive `iterations` / `parallelism` / `memoryPowOfTwo`.
- `Gcm_InvalidMacSize_Throws` (0, -8, 24, 100, 136) and `Gcm_ValidMacSize_Succeeds` (32, 96, 128),
  covering both `CreateGcmParameters` overloads.

## Files touched

**Created**
- `src/Enigma.Cryptography/BlockCiphers/GcmMacSize.cs`
- `docs/done/CODE-REVIEW-001-PHASE07.md`

**Modified**
- `src/Enigma.Cryptography/BlockCiphers/BlockCipherService.cs`
- `src/Enigma.Cryptography/BlockCiphers/BlockCipherParametersFactory.cs`
- `src/Enigma.Cryptography/BlockCiphers/IBlockCipherParametersFactory.cs`
- `src/Enigma.Cryptography/StreamCiphers/StreamCipherService.cs`
- `src/Enigma.Cryptography/Hash/HashService.cs`
- `src/Enigma.Cryptography/PublicKey/PublicKeyService.cs`
- `src/Enigma.Cryptography/PublicKey/IPublicKeyService.cs`
- `src/Enigma.Cryptography/PQC/MLDsaService.cs`
- `src/Enigma.Cryptography/PQC/MLKemService.cs`
- `src/Enigma.Cryptography/KDF/Argon2Service.cs`
- `src/Enigma.Cryptography/KDF/IArgon2Service.cs`
- `src/Enigma.Cryptography.Cli/Commands/BlockCipherCommand.cs`
- `src/Enigma.Cryptography.Desktop/ViewModels/BlockCipherPageViewModel.cs`
- `src/UnitTests/Validation/ArgumentValidationTests.cs`
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md`

## Deviations & follow-ups

- **Amplified beyond the finding's literal locations**, per the two confirmed scope decisions above:
  delegate null-checks cover PublicKey/PQC (not just the three named services), and GCM validation
  lives in the library too (not only CLI/Desktop). This is consistent with the plan's "validate
  consistently" recommended fix and makes the GCM rule unit-testable.
- **GCM valid range = BouncyCastle's** (32–128 bits, multiple of 8), deliberately not the narrower
  NIST set {96,104,112,120,128,(64,32)}, so the library never rejects a value the engine would accept.
- **`keySize` lower bound** is `<= 0` only (matches the existing `size` checks in Pbkdf2/Argon2);
  no algorithm-specific minimum (e.g. RSA ≥ 512/2048) is enforced, since `PublicKeyService` is
  algorithm-agnostic.
- **Argon2 `argon2Variant`/`argon2Version` left as raw ints** — converting those to enums is
  explicitly PHASE08's scope, not validation.
- **No CLI/Desktop test coverage** for the GCM guard (no CLI/Desktop test project exists yet — that
  is PHASE10); the library-level `GcmMacSize`/`CreateGcmParameters` tests cover the shared rule.
- **Line endings (CRLF):** no line-ending churn observed in the touched files; no action taken
  (recommendation-only per the workflow).

## Build / test evidence

- `dotnet build -warnaserror` (whole solution, all TFMs): **Build succeeded, 0 Warning(s), 0 Error(s)**.
- `dotnet test src/UnitTests/UnitTests.csproj`: **Passed — Failed: 0, Passed: 1400, Skipped: 0**.
  (The `MTP0001` line is a pre-existing Microsoft.Testing.Platform informational warning about VSTest
  properties, unrelated to this change and not a compiler warning.)
