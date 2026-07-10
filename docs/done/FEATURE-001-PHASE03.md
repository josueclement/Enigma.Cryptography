# FEATURE-001-PHASE03 — HOTP module — Completion record

## Summary

Added an HMAC-based One-Time Password (HOTP) module per **RFC 4226**, exposed with the library's
standard Service + Factory shape in the new `Enigma.Cryptography.Otp` namespace. HOTP is the crypto
primitive TOTP (PHASE04) will compose on top of. It derives codes from a caller-owned shared secret
and a counter, delegating HMAC computation to the PHASE02 `IHmacServiceFactory` (constructor-injected
into the HOTP factory). Verification supports a forward look-ahead window and can report the matched
counter so a server can advance its stored counter / reject replays.

## Files/modules touched

**Created — library (`src/Enigma.Cryptography/Otp/`):**
- `OtpHashAlgorithm.cs` — enum (`Sha1`/`Sha256`/`Sha512`) shared by the OTP layer; selects the HMAC
  digest and (later) serializes into the otpauth URI.
- `IHotpService.cs` / `HotpService.cs` — `Generate(long counter)` (RFC 4226 §5.3 dynamic
  truncation + modulo), `Verify(code, counter, window = 0)` and a matched-counter overload
  `Verify(code, counter, window, out long matchedCounter)`. Constant-time code comparison, full
  window iteration (no early exit). Digits constrained to 4–9 (default 6); secret is caller-owned
  and never cleared; a single instance is reusable/thread-safe (fresh HMAC per call, via the HMAC
  service).
- `IHotpServiceFactory.cs` / `HotpServiceFactory.cs` — ctor injects `IHmacServiceFactory`;
  `Create(byte[] secret, int digits = 6, OtpHashAlgorithm algorithm = Sha1)`.

**Created — tests (`src/UnitTests/Otp/`):**
- `hotp.csv` — RFC 4226 Appendix D vectors (secret ASCII `12345678901234567890`, counters 0–9).
- `HotpTests.cs` — CSV-driven `[Theory]` over the App. D vectors, plus: 8-digit truncation
  (`84755224` for counter 0), exact-counter verify, wrong-code reject, default-window rejects the
  adjacent counter, forward-window finds a drifted counter (reports matched counter), out-of-window
  reject, negative-window guard, invalid-digits guard (3 and 10), null-secret and null-factory guards.

**Modified:**
- `src/UnitTests/UnitTests.csproj` — added `Otp\hotp.csv` with `PreserveNewest`.
- `docs/roadmap.md`, `docs/plan/FEATURE-001.md` — PHASE03 status → DONE.

## Deviations & follow-ups

- **API change vs. plan (constant-time compare):** the plan specified
  `Org.BouncyCastle.Utilities.Arrays.ConstantTimeAreEqual`, but that method is **obsolete** in the
  pinned BouncyCastle 2.6.2 (CS0618: "Use 'FixedTimeEquals' instead"), which would break the
  zero-warning DoD. Switched to `Arrays.FixedTimeEquals` — the vendor-recommended replacement with
  identical constant-time semantics. No behavioral change.
- **Test-run environment (not a code issue):** `dotnet test` fails to launch on this machine unless
  `DOTNET_ROOT=/home/jo/.dotnet` is exported (the app host defaults to `/usr/share/dotnet`, which
  isn't present). `dotnet build` is unaffected. Follow-up (optional): set `DOTNET_ROOT` in the shell
  profile or a `global.json`/launch script so `dotnet test` works without the manual export.
- **Line endings (recommendation only, per house rule):** unchanged from PHASE01/02 — the working
  tree shows CRLF↔LF churn on pre-existing files. Consider a `.gitattributes`
  `* text=auto eol=lf` normalization as a **separate** task; not addressed here.
- **`MTP0001` warning during `dotnet test`:** the Microsoft.Testing.Platform build emits a
  pre-existing `MTP0001` (VSTest-specific properties ignored) warning from the test tooling — not
  produced by this change and not part of the `dotnet build` output. Left as-is.

## Build/test evidence

- **Build:** `dotnet build` → `Build succeeded. 0 Warning(s), 0 Error(s)` (netstandard2.0 + net8.0
  library, net10.0 tests).
- **Tests:** `DOTNET_ROOT=/home/jo/.dotnet dotnet test` → `Passed! - Failed: 0, Passed: 1295,
  Skipped: 0, Total: 1295`.
- **HOTP tests in isolation:** xUnit v3 runner `-class UnitTests.Otp.HotpTests` →
  `Total: 21, Errors: 0, Failed: 0, Skipped: 0`. The 10 RFC 4226 Appendix D vectors
  (`755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489`) pass.
