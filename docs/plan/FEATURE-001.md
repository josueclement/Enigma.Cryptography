# FEATURE-001 — TOTP support (HMAC + Base32 + HOTP + TOTP + provisioning)

**Status: IN PROGRESS** · Multi-phase · Target version 4.4.0 (additive, no breaking changes)

## Context

Enigma.Cryptography wraps BouncyCastle with a consistent Service+Factory abstraction. We want
first-class **TOTP** (RFC 6238) so consumers can enroll and verify authenticator-app codes. TOTP
is built on **HOTP** (RFC 4226), whose only crypto primitive is **HMAC** — which the library does
not currently expose (it only has plain digests). Authenticator secrets are exchanged as
**Base32** text, which the library also lacks (it has Base64 and Hex).

Rather than one monolithic `TotpGenerator` (the reference sketch), we build the missing primitives
as their own reusable modules that slot into existing conventions, then compose TOTP on top:

    Base32 (DataEncoding)   HMAC (Hmac)
             \                 |
              \             HOTP (Otp) ── time→counter ──► TOTP (Otp) ──► provisioning (otpauth URI)

**Verified facts driving the design**
- BouncyCastle 2.6.2 ships `HexEncoder` / `UrlBase64Encoder` / `Base64` but **no Base32 encoder**
  (confirmed against the shipped assembly). Base32 is therefore hand-rolled to RFC 4648.
- HMAC is available via `Org.BouncyCastle.Crypto.Macs.HMac` + `KeyParameter` + the existing
  `Sha1Digest`/`Sha256Digest`/`Sha512Digest`.
- No new external dependency is introduced (QR generation is explicitly out of scope).

## Confirmed decisions

- **HMAC** = general-purpose module mirroring `Hash`: synchronous `byte[] ComputeHmac(byte[] data)`
  **and** async `Task<byte[]> ComputeHmacAsync(Stream, IProgress<int>?, CancellationToken)`
  (ArrayPool streaming), with a per-algorithm factory (`CreateHmacSha1Service`/`…Sha256…`/`…Sha512…`),
  no enum — exactly the `HashService`/`HashServiceFactory` shape. Key is supplied at service
  creation and is **caller-owned** (never cleared), consistent with the KDF convention.
- **HOTP** exposed as its own module (RFC 4226, counter-based); **TOTP** composes it.
- **TOTP** exposed via Service+Factory (`ITotpService`/`TotpService` + `ITotpServiceFactory`),
  depending on the HOTP factory (which depends on the HMAC factory) — constructor-injected.
- **Verify** returns `bool`, with an overload exposing the **matched time-step** (`out long`) so a
  server can implement replay protection (reject codes with step ≤ last accepted). Replay tracking
  itself is the consumer's responsibility (documented).
- **Secret** is **caller-owned** — services use the array directly, no defensive clone, not
  `IDisposable` (consistent with KDF).
- **Base32** = `Base32Service : IEncodingService` in `DataEncoding` (no factory, like Base64/Hex),
  RFC 4648 **padded** `Encode`, **tolerant** `Decode` (ignores whitespace/case/padding). The
  otpauth URI strips padding from the secret (authenticator-app convention).
- **Provisioning** in scope: secret generation, otpauth URI **build** and **parse**. QR image
  generation is **out** (would require a new dependency in a BouncyCastle-only library).
- **Parameters** passed as individual optional args (`digits`, `periodSeconds`, `algorithm`),
  matching the existing factory style.
- **Namespaces**: `Enigma.Cryptography.Hmac` and `Enigma.Cryptography.Otp` (HOTP + TOTP +
  provisioning + `OtpHashAlgorithm` enum); `Base32Service` stays in `Enigma.Cryptography.DataEncoding`.

## House conventions applied (no need to ask)

- File-scoped namespaces; namespace = folder path; XML docs on every public member
  (`GenerateDocumentationFile` is on → undocumented members warn); `<inheritdoc/>` on impls.
- Nullable enabled; `LangVersion 14`; multi-target `netstandard2.0;net8.0` (use the array-based
  `Stream.ReadAsync(buffer,0,count,ct)` overload, no `Memory<byte>` overload; keep APIs ns2.0-safe).
- Null/argument guards via `ArgumentNullException` / `ArgumentException` / `ArgumentOutOfRangeException`.
- Constant-time code comparison via `Org.BouncyCastle.Utilities.Arrays.ConstantTimeAreEqual`, no
  early exit in the verify window (as in the reference).
- HMAC service reusable/thread-safe: a fresh `HMac` is created and `Init`-ed per call.
- `OtpHashAlgorithm` enum lives at the OTP layer (needed to serialize the algorithm into the
  otpauth URI and to select the HMAC factory method); TOTP/HOTP map it to the HMAC factory.
- Provisioning URI build/parse are **stateless serialization → static utility class**
  (`OtpProvisioning`), per the library's PemUtils/X509Utils precedent; secret generation delegates
  to `RandomUtils.GenerateRandomBytes`.
- Base32 also surfaced via `EncodingExtensions` (`ToBase32String`/`FromBase32String`) with a
  `static readonly` singleton, matching the existing C# 14 `extension(...)` block pattern.
- Tests: xUnit v3; CSV-driven `[Theory]`/`[MemberData]` for algorithm modules, `[Fact]`
  round-trip for the encoder; CSVs individually listed in `UnitTests.csproj` with `PreserveNewest`;
  tests under `src/UnitTests/<Module>/`.
- Library stays DI-agnostic (no `IServiceCollection` registration); consumers `new` up factories.

## Defaults applied (low-impact)

- Defaults: `digits = 6`, `periodSeconds = 30`, `algorithm = Sha1`, verify `window = 1` (RFC 6238
  defaults / authenticator-app compatibility). Digits accepted range 4–9 (per the reference).
- Secret generation default size **20 bytes** (160-bit), minimum 16.
- HMAC async buffer default 4096 (as in `HashService`).
- Base32 `Decode` throws `FormatException` on invalid characters.
- Multi-phase item, build order following the dependency chain (below).

## Phase breakdown

### PHASE01 — Base32 encoder — Status: DONE
- **New** `src/Enigma.Cryptography/DataEncoding/Base32Service.cs` — `: IEncodingService`,
  hand-rolled RFC 4648, padded `Encode`, tolerant `Decode`.
- **Modify** `src/Enigma.Cryptography/Extensions/EncodingExtensions.cs` — add `Base32Service`
  singleton + `ToBase32String()` / `FromBase32String()`.
- **New** `src/UnitTests/DataEncoding/Base32ServiceTests.cs` — RFC 4648 §10 vectors
  (`f`→`MY======`, `fo`→`MZXQ====`, `foo`→`MZXW6===`, `foob`→`MZXW6YQ=`, `fooba`→`MZXW6YTB`,
  `foobar`→`MZXW6YTBOI======`), round-trip, empty input, tolerant decode (lowercase/spaces/no
  padding), invalid-char throws.
- **Acceptance**: RFC 4648 vectors pass both directions; build clean; existing tests unaffected.

### PHASE02 — HMAC module — Status: DONE
- **New** `Hmac/IHmacService.cs`, `Hmac/HmacService.cs` (mirror `HashService`: ctor takes a digest
  factory + caller-owned key + buffer size; sync `ComputeHmac` and async streaming `ComputeHmacAsync`),
  `Hmac/IHmacServiceFactory.cs`, `Hmac/HmacServiceFactory.cs`
  (`CreateHmacSha1Service`/`Sha256`/`Sha512`, each `(byte[] key, int bufferSize = 4096)`).
- **New** `src/UnitTests/Hmac/…` + CSVs — RFC 2202 (HMAC-SHA1) and RFC 4231 (HMAC-SHA256/512)
  vectors; assert sync and async paths produce identical output.
- **Modify** `src/UnitTests/UnitTests.csproj` — add CSV `<None Update … PreserveNewest>` entries.
- **Acceptance**: RFC 2202/4231 vectors pass; sync==async; build clean.

### PHASE03 — HOTP module — Status: DONE
- **New** `Otp/OtpHashAlgorithm.cs` (enum `Sha1`/`Sha256`/`Sha512`).
- **New** `Otp/IHotpService.cs`, `Otp/HotpService.cs` (RFC 4226 dynamic truncation + modulo; uses
  `IHmacServiceFactory`; `Generate(long counter)`, `Verify(code, counter, window)` +
  matched-counter overload), `Otp/IHotpServiceFactory.cs`, `Otp/HotpServiceFactory.cs`
  (ctor injects `IHmacServiceFactory`; `Create(byte[] secret, int digits = 6, OtpHashAlgorithm = Sha1)`).
- **New** `src/UnitTests/Otp/HotpTests.cs` + CSV — RFC 4226 Appendix D (secret
  `12345678901234567890`, counters 0–9 → `755224,287082,359152,969429,338314,254676,287922,162583,399871,520489`).
- **Modify** `UnitTests.csproj` (CSV).
- **Acceptance**: RFC 4226 App. D vectors pass; build clean.

### PHASE04 — TOTP module + provisioning + docs/version — Status: TODO
- **New** `Otp/ITotpService.cs`, `Otp/TotpService.cs` (composes `IHotpService` via time→counter;
  `Generate(DateTimeOffset? = null)`, `Verify(code, window = 1, DateTimeOffset? = null)` +
  matched-step (`out long`) overload, `GetRemainingSeconds(DateTimeOffset? = null)`; caller-owned
  secret), `Otp/ITotpServiceFactory.cs`, `Otp/TotpServiceFactory.cs`
  (ctor injects `IHotpServiceFactory`; `Create(byte[] secret, int digits = 6, int periodSeconds = 30, OtpHashAlgorithm = Sha1)`).
- **New** `Otp/OtpProvisioning.cs` (static) — `GenerateSecret(int size = 20)` (→ `RandomUtils`),
  `BuildUri(issuer, accountName, secret, digits = 6, periodSeconds = 30, algorithm = Sha1)`
  (Base32 secret, padding stripped), `ParseUri(string)` → `OtpAuthParameters` record.
- **New** `src/UnitTests/Otp/TotpTests.cs` + CSV — RFC 6238 Appendix B (per-algorithm seeds: SHA1
  20-byte, SHA256 32-byte, SHA512 64-byte; times 59 / 1111111109 / 1111111111 / 1234567890 /
  2000000000 → 8-digit codes), plus `Verify` window / matched-step / `GetRemainingSeconds` tests;
  `src/UnitTests/Otp/OtpProvisioningTests.cs` (URI build known-vector, build↔parse round-trip,
  secret length).
- **Modify** `UnitTests.csproj` (CSVs); `Enigma.Cryptography.csproj` **Version 4.3.0 → 4.4.0**;
  `README.md` (module table + short usage), `CLAUDE.md` (module table rows for Hmac/Otp/Base32),
  `RELEASENOTES.md` (v4.4.0 section).
- **Acceptance**: RFC 6238 App. B vectors pass for all three algorithms; URI build/parse round-trip;
  full build clean (zero warnings); entire test suite green.

## Suggested branches (created later by `/build`, from current HEAD)
- `feature/feature-001-phase01-base32`
- `feature/feature-001-phase02-hmac`
- `feature/feature-001-phase03-hotp`
- `feature/feature-001-phase04-totp`

## Verification (end-to-end)
- `dotnet build` — zero warnings (XML-doc + `TreatWarningsAsErrors` where applicable).
- `dotnet test` — full suite; per phase run e.g. `dotnet test --filter-class …Base32ServiceTests`
  / `…HotpTests` / `…TotpTests`.
- Spot-check the canonical vector: TOTP secret ASCII `12345678901234567890`, `digits: 8`, time
  Unix 59 ⇒ `94287082`.

## Notes / follow-ups
- **Line endings (recommendation only, not part of this feature):** the working tree shows
  widespread modified files consistent with CRLF↔LF churn. Consider a `.gitattributes`
  `* text=auto eol=lf` normalization as a **separate** task; not addressed here.
