# FEATURE-001-PHASE04 — TOTP module + provisioning + docs/version

**Status: DONE** · Completes FEATURE-001 (final phase).

## Summary

Added the TOTP layer (RFC 6238) on top of the HOTP module delivered in PHASE03, plus otpauth
provisioning and the release documentation/version bump. TOTP is composed on `IHotpService` by
mapping wall-clock time to an HOTP counter (`counter = unixSeconds / periodSeconds`); verification
maps a symmetric drift window onto HOTP's forward-only window and reports the matched time step for
replay protection. Provisioning is a stateless static utility (`OtpProvisioning`) that generates
secrets and builds/parses `otpauth://totp/` URIs, following the library's `PemUtils`/`X509Utils`
precedent. This phase also bumped the package to 4.4.0 and documented the whole feature (Base32 +
HMAC + HOTP + TOTP + provisioning) in the README, project CLAUDE.md module table, and release notes.

## Files/modules touched

**Created (library — `src/Enigma.Cryptography/Otp/`)**
- `ITotpService.cs` — TOTP contract: `Generate`, `Verify` (+ matched-step overload), `GetRemainingSeconds`.
- `TotpService.cs` — RFC 6238 implementation composed on `IHotpService`.
- `ITotpServiceFactory.cs` / `TotpServiceFactory.cs` — factory injecting `IHotpServiceFactory`.
- `OtpProvisioning.cs` — static: `GenerateSecret`, `BuildUri`, `ParseUri`.
- `OtpAuthParameters.cs` — read-only parsed-URI parameters (see deviation below).

**Created (tests — `src/UnitTests/Otp/`)**
- `TotpTests.cs` — RFC 6238 Appendix B vectors + Verify/window/matched-step/`GetRemainingSeconds`/guards.
- `OtpProvisioningTests.cs` — URI known-vector, build↔parse round-trip, secret generation, parse errors.
- `totp.csv` — RFC 6238 Appendix B vectors (5 times × 3 algorithms, 8-digit).

**Modified**
- `src/UnitTests/UnitTests.csproj` — added `Otp\totp.csv` (`PreserveNewest`).
- `src/Enigma.Cryptography/Enigma.Cryptography.csproj` — `Version` 4.3.0 → 4.4.0.
- `README.md` — Features list; new HMAC and One-Time Passwords (HOTP/TOTP) sections; Base32 in the Data encoding section.
- `CLAUDE.md` — module table: added `Hmac` and `Otp` rows; `DataEncoding` now lists Base32.
- `RELEASENOTES.md` — new v4.4.0 section covering the full feature.
- `docs/roadmap.md`, `docs/plan/FEATURE-001.md` — statuses → DONE (phase and item).

## Deviations & follow-ups

- **`OtpAuthParameters`: `record` → `sealed class`.** The plan specified a `record`, but positional
  records require `System.Runtime.CompilerServices.IsExternalInit`, which `netstandard2.0` does not
  provide (compile error CS0518). The codebase has no such polyfill and no existing records. Rather
  than introduce a compiler shim, `OtpAuthParameters` was implemented as a `sealed class` with
  `get`-only, constructor-set properties — matching the established read-only-DTO pattern already
  used by `X509/CertificateInfo`. Same members and property names; no behavioral or public-API-shape
  difference for consumers reading the fields.
- **RELEASENOTES.md had no v4.3.0 section** (the file jumped from a live v4.2.0 doc while the csproj
  was already at 4.3.0). This phase added the v4.4.0 section as planned and did not backfill 4.3.0.
  Follow-up (optional): add a retroactive v4.3.0 section for whatever shipped in that bump.
- **README structure:** the plan said "module table + short usage"; the README has no single module
  table but per-module sections. Added HMAC and OTP sections in that existing style — same intent.
- **Line endings (recommendation only, not actioned):** not re-verified this phase; the FEATURE-001
  plan already noted possible CRLF↔LF churn in the working tree. Consider a `.gitattributes`
  `* text=auto eol=lf` normalization as a separate task.

## Build/test evidence

- `dotnet build` — **succeeded, 0 warnings, 0 errors** (netstandard2.0 + net8.0).
- `dotnet test` — **1344 passed, 0 failed, 0 skipped** (full suite, net10.0).
- New OTP test classes in isolation — **49 passed, 0 failed** (`TotpTests` + `OtpProvisioningTests`).
- Acceptance criteria met: RFC 6238 Appendix B vectors pass for SHA1/SHA256/SHA512 (with their
  distinct 20/32/64-byte seeds); otpauth URI build/parse round-trips; canonical spot-check
  (secret ASCII `12345678901234567890`, 8 digits, Unix 59 → `94287082`) is the first CSV row and passes.
- Environment note: the net10.0 test apphost needs `DOTNET_ROOT=/home/jo/.dotnet` set to locate the
  runtime in this WSL setup; with it set the suite runs cleanly.
