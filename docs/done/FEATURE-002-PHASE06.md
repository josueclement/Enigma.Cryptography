# FEATURE-002 · PHASE06 — OTP (HOTP/TOTP/provisioning) page

## Summary

Added a single **OTP** page to the `Enigma.Cryptography.Desktop` app, surfacing the library's `Otp` module
through in-page selectors (one page, not one page per operation — per the plan):

- **Mode** selector — **TOTP** (RFC 6238, time-based; default) or **HOTP** (RFC 4226, counter-based); the
  mode toggles the matching parameter group (counter for HOTP; period + remaining-seconds for TOTP).
- **Shared secret** — entered in a selectable encoding: **Base32** (the authenticator-app convention and the
  default), Hex, Base64 or UTF-8. A **Generate** button fills it from `OtpProvisioning.GenerateSecret(size)`
  (size ≥ 16, default 20).
- **Parameters** — digits (4–9, default 6), algorithm (SHA-1 / SHA-256 / SHA-512), and the mode factor
  (HOTP counter, or TOTP period seconds).
- **Generate code** — produces the code; for TOTP it also reports the seconds remaining in the current step
  (`ITotpService.GetRemainingSeconds`).
- **Verify code** — checks a code with a look-ahead/drift window and reports the matched counter (HOTP) or
  time step (TOTP) via the `Verify(..., out matched)` overloads; result shown inline and via InfoBar.
- **Provisioning URI** — `OtpProvisioning.BuildUri(...)` builds an `otpauth://totp/` URI from the current
  secret/issuer/account/digits/period/algorithm; **Parse URI** reads a pasted URI back into all those fields
  (switching to TOTP mode, since provisioning is TOTP-only) — a full build↔parse round-trip.

The page follows the established grammar: derives from `PageViewModelBase`, semi-auto `SetProperty`
properties, `InputEncodingHelper` for Hex/Base64/UTF-8 text↔bytes (plus the library `Base32Service` for the
Base32 option), Carbon `SettingsCardExpander` / editors, and DI registration (view Transient, VM Singleton)
with a nav item. All operations are a single HMAC and run **inline without an overlay** (mirroring KDF's
`GenerateSalt` / Random Bytes' `Generate`); input errors and results surface through the shared InfoBar.

The factories are composed directly per the plan — `HmacServiceFactory → HotpServiceFactory →
TotpServiceFactory` — via DI; `OtpProvisioning` is used statically. No library code was changed.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/ViewModels/OtpPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/OtpPageView.axaml` (+ `.axaml.cs`)

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered `IHotpServiceFactory` and
  `ITotpServiceFactory` (singletons) in `AddCryptoFactories` (both are stateless; `HotpServiceFactory` takes
  the already-registered `IHmacServiceFactory`, `TotpServiceFactory` takes `IHotpServiceFactory`); registered
  `OtpPageView` (transient) + `OtpPageViewModel` (singleton) in `AddPagesAndViewModels`; added
  `using Enigma.Cryptography.Otp;`.
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the **OTP** navigation item
  (`Icon.clock`), after Stream Tools.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE06 status → DONE (the `FEATURE-002` item row stays
  `IN PROGRESS`; phases 07–09 remain).

`HomePageViewModel` already lists "One-time passwords (HOTP, TOTP)" in `Modules` and its `Description`, so it
needed no change.

## Deviations & follow-ups

- **Secret encoding adds Base32 (page-local), not in `InputEncodingHelper`.** OTP secrets are conventionally
  Base32, so the page offers Base32 (default) plus the shared Hex/Base64/UTF-8. Base32 is handled with the
  library's `Base32Service` inside the VM; the other three delegate to the shared `InputEncodingHelper`. The
  shared helper was left untouched (it is used by KDF, ciphers, etc. with exactly three options) to avoid a
  cross-page behaviour change.
- **HOTP counter is bound as `int` (cast to the API's `long`).** `IntEditor` binds `int`; the library's
  `Generate(long counter)` / `Verify(..., long counter, ...)` take a `long`. A non-negative `int` counter
  (up to ~2.1 billion) is far beyond any interactive demo need; the `int→long` widening is implicit and
  lossless. No custom long editor was introduced.
- **Provisioning is TOTP-only** because `OtpProvisioning` builds/parses only `otpauth://totp/` URIs (a library
  fact, not a page limitation). The provisioning section is always visible and uses the shared
  period/digits/algorithm/secret fields; **Parse** switches the page to TOTP mode so the parsed values display
  correctly. **TOTP provisioning = URI text build/parse only, no QR image** — as the plan states (no QR
  library in the stack).
- **No numeric range pre-validation via editor properties.** `IntEditor` is used (as elsewhere in this app)
  with only `Title`/`Value`/`PlaceholderText`; out-of-range values (digits outside 4–9, period ≤ 0, secret
  size < 16, negative window) surface as a friendly InfoBar warning rather than editor validation state.
- **No new automated app tests** (per the plan). Verified via a throwaway console (see below); no test code
  was added to the repo. The existing library suite still passes.
- **No CRLF / line-ending changes** were made in the touched/created files.

## Build/test evidence

- **Build**: `dotnet build` (full `Enigma.Cryptography.slnx`) and the Desktop csproj →
  **Build succeeded. 0 Warning(s), 0 Error(s)** (`TreatWarningsAsErrors` on; no `NU1605`). Because
  `AvaloniaUseCompiledBindingsByDefault=true`, a bad `{Binding}` path or `x:DataType` mismatch is a build
  error — the clean build confirms every binding in `OtpPageView` resolves against `OtpPageViewModel`, and
  that `Icon.clock` and the Carbon editors are valid. One transient nullable-flow error (passing `string?`
  `Issuer` to `BuildUri`'s `string issuer`) was fixed by passing `Issuer ?? string.Empty` (the API documents
  null/empty as "omit issuer").
- **Library test suite**: `dotnet test src/UnitTests` → **Passed! Failed: 0, Passed: 1344, Skipped: 0**
  (net10.0). Requires `DOTNET_ROOT=/home/jo/.dotnet` for the test apphost to resolve the runtime in this
  environment — an env quirk, not a code issue.
- **Acceptance — RFC spot-check + URI round-trip (in lieu of a headless GUI run):** the exact call-paths the
  VM uses were exercised against the library via a throwaway console
  (`HmacServiceFactory → HotpServiceFactory → TotpServiceFactory` + `OtpProvisioning`). **ALL CHECKS PASSED**:
  - **HOTP (RFC 4226, SHA-1, 6 digits)** vectors: counter 0 → `755224`, 1 → `287082`, 5 → `254676`;
    `Verify` accepts the right code (exact and within a look-ahead window, reporting matched counter 1) and
    rejects a wrong one.
  - **TOTP (RFC 6238, SHA-1, 8 digits, 30 s)** vectors: T=59 → `94287082`, T=1111111109 → `07081804`;
    `Verify` matches (reporting step 1) and `GetRemainingSeconds(T=59)` == 1.
  - **Provisioning URI build↔parse round-trip**: `GenerateSecret(20)` → `BuildUri(issuer, account, …, SHA256)`
    → `ParseUri` returns matching issuer, account, digits, period, algorithm and **identical secret bytes**;
    Base32 `decode(encode(secret))` == secret.
- **Not verified here:** the interactive GUI click-through (headless WSL, no display) — the plan's manual run
  remains for the user. Static verification (clean compiled-bindings build + DI graph mirroring PHASE01–05 +
  library call-path spot-checks against RFC vectors) is green.

## Line endings (recommendation only)

No line-ending churn was observed while building this phase (the tree was clean at branch time). The standing
recommendation from earlier phases still applies: a `.gitattributes` with `* text=auto eol=lf` (plus a one-off
`git add --renormalize .`) would prevent CRLF↔LF churn on Windows-path checkouts. Not actioned as part of this
phase.
