# Enigma.Cryptography v5.0.0 Release Notes

A major release that consolidates the CODE-REVIEW-001 security-and-consistency review and adds
`net10.0` to the supported target frameworks. It contains **breaking changes** — read
*Breaking Changes & Migration* below before upgrading.

## New Features

- **RSA-OAEP encryption (CODE-REVIEW-001)** — new `PublicKeyServiceFactory.CreateRsaOaepService(RsaOaepHash oaepHash = Sha256, string signerAlgorithm = "SHA256withRSA")` exposes OAEP padding (the modern recommendation) alongside the existing PKCS#1 v1.5 `CreateRsaService`. The OAEP digest — used for both the OAEP hash and the MGF1 mask generation — is selectable via the new `RsaOaepHash` enum (`Sha1`, `Sha256`, `Sha384`, `Sha512`), defaulting to SHA-256. The PKCS#1 v1.5 API is unchanged and remains available for compatibility. (Adds a method to `IPublicKeyServiceFactory` — additive for consumers; see the signature note under *Breaking Changes* for interface implementers.)
- **Selectable PBKDF2 PRF (CODE-REVIEW-001)** — `IPbkdf2Service.GenerateKey` gains an optional `Pbkdf2Prf prf` parameter selecting the pseudorandom function (HMAC digest) via the new `Pbkdf2Prf` enum (`HmacSha1`, `HmacSha256`, `HmacSha384`, `HmacSha512`). It defaults to `HmacSha1` so existing behavior is unchanged; `HmacSha256` or stronger is recommended for new use. (Source-compatible for callers; changes the compiled signature — recompile consumers.)
- **X.509 chain-validation revocation + narrowed exception handling (CODE-REVIEW-001)** — `IX509CertificateService.ValidateChain` gains an optional trailing `IEnumerable<X509Crl>? crls` parameter: when CRLs are supplied, revocation checking is enabled and every certificate in the path is checked against them (a revoked certificate fails); when omitted (the default), revocation is not performed, so behavior is unchanged. The no-revocation-by-default limitation — and that CRLs are never fetched from the network — is now documented on the API. Separately, two over-broad `catch {}` blocks in `X509Utils` (`ExtractSubjectAlternativeNames`, `IsCurrentlyValid`) were narrowed to the expected exception types so genuine errors surface instead of being silently swallowed. (Source-compatible for callers; changes the compiled signature — recompile consumers.)
- **Canonical signer-algorithm constants (CODE-REVIEW-001)** — new `Enigma.Cryptography.SignatureAlgorithms` class exposes the RSA signature-algorithm names as constants (`Sha1WithRsa`, `Sha256WithRsa`, `Sha384WithRsa`, `Sha512WithRsa`), giving the previously scattered magic strings a single source of truth in the canonical JCA / BouncyCastle casing (lower-case `with`, e.g. `SHA256withRSA`). The X.509 factory's prior `SHA256WithRSA` casing is normalized to match — functionally identical, since BouncyCastle resolves algorithm names case-insensitively.
- **`IEncodingServiceFactory` added (CODE-REVIEW-001)** — new `IEncodingServiceFactory` / `EncodingServiceFactory` create the Base64, hexadecimal, and Base32 encoders, bringing `DataEncoding` in line with the Service+Factory pattern used by every other module. The encoders can still be constructed directly.
- **`CryptoDefaults.StreamBufferSize` added (CODE-REVIEW-001)** — the `4096`-byte default stream buffer size, previously a magic number duplicated across the block-cipher, stream-cipher, hash, and HMAC APIs, is now the single public constant `Enigma.Cryptography.CryptoDefaults.StreamBufferSize`.

## Security Hardening

- **Argument-validation hardening (CODE-REVIEW-001)** — service constructors that took a factory delegate now throw `ArgumentNullException` for a null delegate instead of failing later with a `NullReferenceException` (`BlockCipherService`, `StreamCipherService`, `HashService`, `PublicKeyService`, `MLDsaService`, `MLKemService`). Numeric parameters are range-checked: `PublicKeyService.GenerateKeyPair(keySize)` rejects a non-positive key size, and `Argon2Service.GenerateKey` rejects non-positive `iterations`, `parallelism`, and `memoryPowOfTwo`. These changes only reject input that was already invalid; valid calls are unaffected. (GCM tag-size validation via the new `GcmMacSize` helper is listed under *Breaking Changes* because it now throws where callers previously passed out-of-range sizes.)

## Breaking Changes & Migration

- **Argon2 variant/version are now enums.** `IArgon2Service.GenerateKey` replaces the raw `int argon2Variant = 0x02` / `int argon2Version = 0x13` parameters with the new `Argon2Variant` (`Argon2d`/`Argon2i`/`Argon2id`) and `Argon2Version` (`Version10`/`Version13`) enums. Defaults are unchanged (`Argon2id` / `Version13`); the enum values match the previous integers, so behavior is identical.
  *Migrate:* replace integer arguments with the matching enum members (`0x02` → `Argon2Variant.Argon2id`, `0x13` → `Argon2Version.Version13`).
- **Factory-method naming standardized.** Service factories now uniformly follow `Create<Thing>Service()`: ML-KEM's `CreateKem512()/CreateKem768()/CreateKem1024()` become `CreateKem512Service()/CreateKem768Service()/CreateKem1024Service()` (matching the sibling ML-DSA `CreateDsaNNNService()`); `IHotpServiceFactory.Create(...)` → `CreateHotpService(...)`; `ITotpServiceFactory.Create(...)` → `CreateTotpService(...)`; `IX509CertificateServiceFactory.CreateService(...)` → `CreateX509CertificateService(...)`.
  *Migrate:* rename the call sites accordingly.
- **`EncodingExtensions` default encoding is now UTF-8.** The no-argument `byte[].GetString()` and `string.GetBytes()` overloads previously fell back to `Encoding.Default`, which resolves to **UTF-8 on .NET (net8.0/net10.0)** but to the **system ANSI code page on netstandard2.0/.NET Framework** — so the same call produced different bytes/strings depending on the consuming runtime, a correctness trap in a crypto library. Both overloads now default to `Encoding.UTF8` on every target framework, matching the existing `GetUtf8Bytes()` / `GetUtf8String()` helpers. Dedicated `EncodingExtensions` unit tests were added.
  *Migrate:* netstandard2.0/.NET Framework consumers that relied on the ANSI fallback must pass an explicit `Encoding` argument to preserve the old behavior.
- **Service and factory classes are now `sealed`.** All concrete `*Service`/`*Factory` implementations (and `PemPasswordFinder`) are sealed; none were designed for inheritance.
  *Migrate:* compose via the interfaces instead of subclassing (consumers that already did so are unaffected).
- **Dead synchronous stream extensions removed.** The synchronous `Stream.WriteByte(byte)` / `ReadByte()` *extension* methods were removed: `System.IO.Stream` already exposes instance methods of those names, which won overload resolution and shadowed the extensions, making them unreachable. The async `WriteByteAsync`/`ReadByteAsync` and the `WriteBytes`/`ReadBytes` extensions are unaffected.
  *Migrate:* no change is needed in practice — calls already bound to `Stream`'s own `WriteByte`/`ReadByte` instance methods; use `WriteByteAsync`/`ReadByteAsync` for the async path.
- **GCM authentication-tag size is validated.** GCM tag sizes are validated against a single shared rule via the new public `Enigma.Cryptography.BlockCiphers.GcmMacSize` helper (valid = a multiple of 8 in the 32–128 bit range): `BlockCipherParametersFactory.CreateGcmParameters` now throws `ArgumentException` for an out-of-range size (the CLI rejects a bad `--mac-size` before doing any work, and the Desktop app reports the error instead of silently coercing it to 128).
  *Migrate:* pass a valid tag size (a multiple of 8, 32–128; default 128). Only previously-invalid input is now rejected.

*Signature note:* the optional-parameter additions above (PBKDF2 `prf`, `ValidateChain` `crls`) and the new `CreateRsaOaepService` factory method are source-compatible for callers but change the compiled signatures/interfaces — recompile consumers, and update any custom implementations of `IPbkdf2Service`, `IX509CertificateService`, or `IPublicKeyServiceFactory`.

## Compatibility

- **Target frameworks** — `net10.0` is now a supported target: the library multi-targets `netstandard2.0`, `net8.0`, and `net10.0` (v4.4.0 targeted `netstandard2.0` and `net8.0`). No target framework was removed.
- Built on **BouncyCastle.Cryptography 2.6.2**.

## Version

- Bumped from `4.4.0` to `5.0.0` (major — contains breaking changes).

---

# Enigma.Cryptography v4.4.0 Release Notes

## New Features

TOTP support (FEATURE-001), built from reusable primitives that follow the library's Service+Factory conventions:

- **Base32 encoding (RFC 4648)** — `Base32Service` (`IEncodingService`) with canonical padded `Encode` and a tolerant `Decode` (ignores letter case, embedded whitespace, and missing padding). Surfaced through `EncodingExtensions` as `ToBase32String()` / `FromBase32String()`.
- **HMAC module** — `HmacService` / `HmacServiceFactory` providing HMAC-SHA1, HMAC-SHA256, and HMAC-SHA512, with both a synchronous `byte[]` API and an async streaming API (`IProgress<int>` + `CancellationToken`, `ArrayPool<byte>` buffering), mirroring `HashService`. Keys are caller-owned.
- **HOTP (RFC 4226)** — `HotpService` / `HotpServiceFactory` for counter-based one-time passwords: dynamic truncation, a configurable digit count (4–9), a forward look-ahead window, and constant-time verification that can report the matched counter.
- **TOTP (RFC 6238)** — `TotpService` / `TotpServiceFactory` composed on HOTP via a time-to-counter mapping: a configurable time step, a symmetric drift window, a matched-time-step overload for replay protection, and `GetRemainingSeconds`.
- **otpauth provisioning** — `OtpProvisioning` static helpers to generate secrets and build/parse `otpauth://totp/` URIs (returning `OtpAuthParameters`), plus the `OtpHashAlgorithm` selector. QR-code image generation is out of scope (it would require a new dependency).

Secrets and keys are caller-owned throughout these modules (never cloned or cleared), consistent with the KDF convention.

## Test Coverage

- **Base32** — RFC 4648 §10 vectors (both directions), round-trip, tolerant decode, and invalid-character handling.
- **HMAC** — RFC 2202 (HMAC-SHA1) and RFC 4231 (HMAC-SHA256/512) vectors; sync and async paths verified to agree.
- **HOTP** — RFC 4226 Appendix D vectors (counters 0–9), plus window, matched-counter, and argument-guard tests.
- **TOTP** — RFC 6238 Appendix B vectors for all three algorithms (SHA1/256/512 with their distinct 20/32/64-byte seeds), plus window, matched-step, `GetRemainingSeconds`, and argument-guard tests.
- **Provisioning** — otpauth URI known-vector, build↔parse round-trip, secret generation, and parse-error tests.

## Applications

This version also ships two companion apps that reference the library directly (no shared layer), each covering the full module surface:

- **`enigma-crypto` CLI (FEATURE-003)** — a cross-platform `System.CommandLine` tool exposing every module as a scriptable subcommand (`block`, `stream`, `hash`, `hmac`, `kdf`, `encode`/`decode`, `pad`/`unpad`, `container`, `rand`, `hotp`/`totp`/`otp`, `rsa`, `mldsa`/`mlkem`, `cert`) with file/inline/stdin I/O, selectable output encoding, progress to stderr, and scriptable exit codes. See `src/Enigma.Cryptography.Cli/README.md` for the full command reference.
- **Avalonia desktop app (FEATURE-002)** — a GUI with one page per module.

The apps are `IsPackable=false`; only the core library is published to NuGet.

## Compatibility

- **No breaking changes.** v4.4.0 is a purely additive, drop-in upgrade from v4.3.0 — no source or binary breaks. All new functionality lives in new namespaces (`Enigma.Cryptography.Hmac`, `Enigma.Cryptography.Otp`) plus a new `Base32Service` in `Enigma.Cryptography.DataEncoding`. The only pre-existing type touched is `EncodingExtensions`, which gained `ToBase32String()` / `FromBase32String()` without altering any existing member.
- **Target frameworks unchanged** — `netstandard2.0` and `net8.0`.

## Version

- Bumped from `4.3.0` to `4.4.0`.

---

# Enigma.Cryptography v4.2.0 Release Notes

## Security Fixes

- **ThreadStatic SecureRandom in RandomUtils** — `SecureRandom` is now cached per-thread via `[ThreadStatic]`, eliminating repeated instantiation and ensuring thread safety.
- **Password bytes zeroed in Pbkdf2Service** — UTF-8 password bytes are now cleared in a `finally` block after key derivation to prevent sensitive data from lingering in memory.
- **PemPasswordFinder password clearing** — `PemPasswordFinder` now implements `IDisposable`; the internal `char[]` password is cleared on disposal. `GetPassword()` returns defensive copies.
- **Unbounded length guard in ReadLengthValue** — `ReadLengthValue` and `ReadLengthValueAsync` now accept a `maxLength` parameter (default 10 MB) and throw `InvalidOperationException` for negative or excessive lengths. This guard propagates through `ReadTagLengthValue`.
- **Argument validation on all public methods** — All public service methods now validate inputs with `ArgumentNullException` / `ArgumentException` guards, covering `BlockCipherService`, `StreamCipherService`, `HashService`, `Pbkdf2Service`, `Argon2Service`, `PublicKeyService`, `MLDsaService`, `MLKemService`, `PaddingService`, `NoPaddingService`, `Base64Service`, `HexService`, `PemUtils`, and `RandomUtils`.

## Correctness Fixes

- **Stream.Read loop for StreamExtensions** — All `ReadXxx` / `ReadXxxAsync` methods in `StreamExtensions` now use a read loop (`StreamReadHelpers.ReadExact` / `ReadExactAsync`) instead of a single `Stream.Read` call, correctly handling partial reads from network or buffered streams.
- **Explicit little-endian encoding** — Integer types (`Int16`, `Int32`, `Int64`, `UInt16`, `UInt32`, `UInt64`) now use manual little-endian byte construction for writes and reconstruction for reads, eliminating dependence on `BitConverter.IsLittleEndian`. `Bool`, `Float`, and `Double` use `BitConverter` with a conditional `Array.Reverse` for big-endian safety.
- **PemUtils leaveOpen: true** — `StreamWriter` / `StreamReader` in `SaveKey`, `SavePrivateKey`, `LoadKey`, and `LoadPrivateKey` now pass `leaveOpen: true`, preventing the underlying stream from being disposed after PEM operations.
- **PemUtils SavePrivateKey password clearing** — Password `char[]` is now captured in a local variable and cleared in a `finally` block.

## API Quality

- **KDF Service+Factory pattern** — `Pbkdf2Service` and `Argon2Service` now implement `IPbkdf2Service` / `IArgon2Service` interfaces. New factory interfaces (`IPbkdf2ServiceFactory`, `IArgon2ServiceFactory`) and implementations (`Pbkdf2ServiceFactory`, `Argon2ServiceFactory`) follow the established Service+Factory pattern.
- **Deterministic ML-DSA configuration** — `MLDsaService` now accepts a `bool deterministic` constructor parameter. `IMLDsaServiceFactory` methods (`CreateDsa44Service`, `CreateDsa65Service`, `CreateDsa87Service`) accept an optional `bool deterministic = false` parameter, allowing deterministic signing when needed.
- **CLAUDE.md documentation corrections** — Clarified that only stream-based modules (BlockCiphers, StreamCiphers, Hash) are async; byte[]-based modules (KDF, PublicKey, PQC, Padding, DataEncoding) are synchronous. Added note that `IProgress<int>` reports per-chunk byte deltas, not cumulative totals.

## Test Coverage

- **Block cipher round-trip tests for 8 additional engines** — Twofish, Serpent, Camellia, CAST5, IDEA, SEED, ARIA, SM4 in CBC mode.
- **RSA encrypt/decrypt + GenerateKeyPair tests** — Key generation, encrypt/decrypt round-trip, sign/verify round-trip with generated keypairs.
- **PQC sign + GenerateKeyPair tests** — ML-DSA sign/verify round-trip for all three security levels (44, 65, 87) plus deterministic signing test.
- **PQC encapsulate + GenerateKeyPair tests** — ML-KEM encapsulate/decapsulate round-trip for all three security levels (512, 768, 1024).
- **Base64 and Hex encoding tests** — Round-trip, known vectors, and empty input for both encoding services.
- **Argument validation tests** — `Assert.Throws<ArgumentNullException>` / `Assert.Throws<ArgumentException>` for all null guards and boundary checks across all services.
- **IProgress and CancellationToken tests** — Verifies progress callbacks during hash/encrypt and that pre-cancelled tokens throw `OperationCanceledException`.
- **PEM round-trip tests** — `SaveKey`/`LoadKey` and `SavePrivateKey`/`LoadPrivateKey` round-trips, plus stream-not-disposed regression tests for the `leaveOpen` fix.
- **Coverlet for code coverage** — Added `coverlet.collector` v6.0.4 to the test project for coverage collection.

## Version

- Bumped from `4.1.0` to `4.2.0`.
