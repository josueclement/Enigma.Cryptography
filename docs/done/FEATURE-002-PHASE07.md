# FEATURE-002 · PHASE07 — Asymmetric: Keys & RSA pages

## Summary

Added two pages to the `Enigma.Cryptography.Desktop` app, surfacing the library's `PublicKey` (RSA) module
plus `PemUtils` key serialization, split into key management and operations per the plan:

- **Keys** page — RSA key management:
  - **Generate** an RSA key pair at a chosen size (2048 / 3072 / 4096, default 2048) via
    `IPublicKeyServiceFactory.CreateRsaService().GenerateKeyPair(size)`, run on a background thread behind the
    shared indeterminate overlay (`RunBusyAsync`).
  - **Public key** — save the current public key to PEM (`PemUtils.SaveKey`) and load one back
    (`PemUtils.LoadKey`, rejecting a private-key file).
  - **Private key** — save the current private key to PEM, **optionally encrypted** with a password
    (`PemUtils.SavePrivateKey`, AES-256-CBC; toggle + masked password with reveal), or unencrypted
    (`PemUtils.SaveKey`); load a private key with an optional password (`PemUtils.LoadPrivateKey`, blank for an
    unencrypted key).
  - A status banner reflects which keys are currently loaded.
- **RSA** page — operations over the loaded keys:
  - **Encrypt / Decrypt (PKCS#1)** — encrypt with the public key, decrypt with the private key; small-data
    (single RSA block).
  - **Sign / Verify** — selectable algorithm (SHA-1/256/384/512withRSA, default SHA-256), sign with the
    private key, verify with the public key; result shown inline and via InfoBar.
  - **Data formats** — the message (plaintext / signed data) is read/shown in a selectable encoding
    (UTF-8 / Hex / Base64) and binary values (ciphertext / signature) as Hex or Base64, via the shared
    `InputEncodingHelper`.

Keys generated or loaded on the **Keys** page are published into a new thin, app-internal singleton
`RsaKeyStore` (holds the current public/private `AsymmetricKeyParameter` + a `Changed` event); the **RSA** page
subscribes and reflects key availability. This is the mechanism behind the plan's "using loaded keys" — not a
shared crypto/Tools layer (the library factory is still composed directly in each page).

Both pages follow the established grammar: derive from `PageViewModelBase`, semi-auto `SetProperty`
properties, Carbon `SettingsCardExpander` / editors, and DI registration (view Transient, VM Singleton) with a
nav item. Keygen and PEM file I/O run behind the overlay (`RunBusyAsync` + `Task.Run`); the fast RSA
encrypt/decrypt/sign/verify operations run inline with InfoBar feedback (mirroring the OTP page). No library
code was changed.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/Helpers/RsaKeyStore.cs` — in-memory shared RSA key holder (singleton).
- `src/Enigma.Cryptography.Desktop/ViewModels/KeysPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/KeysPageView.axaml` (+ `.axaml.cs`)
- `src/Enigma.Cryptography.Desktop/ViewModels/RsaPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/RsaPageView.axaml` (+ `.axaml.cs`)

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered `IPublicKeyServiceFactory`
  (singleton) and `RsaKeyStore` (singleton) in `AddCryptoFactories`; registered `KeysPageView` / `RsaPageView`
  (transient) + `KeysPageViewModel` / `RsaPageViewModel` (singleton) in `AddPagesAndViewModels`; added
  `using Enigma.Cryptography.Desktop.Helpers;` and `using Enigma.Cryptography.PublicKey;`.
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the **Keys**
  (`Icon.lock_key_open`) and **RSA** (`Icon.shield_check`) navigation items, after OTP.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE07 status → DONE (the `FEATURE-002` item row stays
  `IN PROGRESS`; phases 08–09 remain).

`HomePageViewModel` already lists "RSA & key management" in `Modules` and its `Description`, so it needed no
change.

## Deviations & follow-ups

- **New `RsaKeyStore` helper to share keys between the two pages.** The plan describes a Keys page that
  loads/generates and an RSA page that uses "loaded keys", but does not spell out the sharing mechanism. Since
  both VMs are DI singletons, a thin singleton state holder with a change event is the natural, easily
  reversible fit (and matches the plan's "owns its own thin internal helpers"). Alternative — each page loading
  keys independently — was rejected as it contradicts "using loaded keys" and would duplicate the key UI.
- **BouncyCastle types (`AsymmetricKeyParameter`) held in the app.** The library exposes these in its public
  API, so BouncyCastle 2.6.2 flows transitively through the `ProjectReference`; no extra package reference was
  needed.
- **RSA ops run inline (no overlay); keygen and file I/O use the overlay.** RSA single-block encrypt / decrypt
  / sign / verify are instantaneous, so they run inline with InfoBar feedback (OTP-page precedent). Key
  generation (up to 4096-bit) and PEM read/write run on a background thread behind the indeterminate overlay.
- **Small-data only for encrypt/decrypt (PKCS#1 single block).** Consistent with the library's
  `IPublicKeyService.Encrypt/Decrypt` (one `ProcessBlock`); input larger than the key permits surfaces a
  friendly error via the VM's try/catch (verified below). No file/streamed hybrid encryption was added (out of
  scope for this phase).
- **PEM file dialogs default to `DefaultPathsOptions.Keys`** (not `.Files`) with a `*.pem` file-type filter and
  a `.pem` default extension.
- **No numeric/format editor pre-validation.** Missing keys, empty inputs and bad encodings surface as
  friendly InfoBar warnings / errors rather than editor validation state (consistent with the app).
- **No new automated app tests** (per the plan). Verified via a throwaway console harness (see below); no test
  code was added to the repo. The existing library suite still passes.
- **No CRLF / line-ending changes** were made in the touched/created files.

## Build/test evidence

- **Build**: `dotnet build` (full `Enigma.Cryptography.slnx`) and the Desktop csproj →
  **Build succeeded. 0 Warning(s), 0 Error(s)** (`TreatWarningsAsErrors` on; no `NU1605`). Because
  `AvaloniaUseCompiledBindingsByDefault=true`, a bad `{Binding}` path or `x:DataType` mismatch is a build
  error — the clean build confirms every binding in `KeysPageView` / `RsaPageView` resolves against its VM, and
  that `Icon.lock_key_open` / `Icon.shield_check` and the Carbon controls/brushes are valid.
- **Library test suite**: `dotnet test src/UnitTests` → **Passed! Failed: 0, Passed: 1344, Skipped: 0**
  (net10.0). Requires `DOTNET_ROOT=/home/jo/.dotnet` for the test apphost to resolve the runtime in this
  environment — an env quirk, not a code issue.
- **Acceptance — keygen/save/load/encrypt/decrypt and sign/verify round-trips (in lieu of a headless GUI
  run):** the exact call-paths the VMs use were exercised against the library via a throwaway console
  (`PublicKeyServiceFactory` + `PemUtils`). **ALL CHECKS PASSED**:
  - **keygen** 2048-bit → public + private present.
  - **public PEM** `SaveKey` → `LoadKey` round-trip; loaded key is not private.
  - **unencrypted private PEM** `SaveKey` → `LoadPrivateKey("")` round-trip; loaded key is private.
  - **encrypted private PEM** `SavePrivateKey(pw)` → `LoadPrivateKey(pw)` round-trip; **wrong password throws**.
  - **encrypt(public) → decrypt(private)** round-trip returns the original plaintext; an **oversized input
    throws** (the friendly-error path).
  - **sign(private) → verify(public)** for **all four** signer algorithms (SHA-1/256/384/512withRSA): valid
    signature accepted, **tampered data rejected**.
- **App start / DI graph**: `dotnet run --project src/Enigma.Cryptography.Desktop` boots the Generic Host and
  logs "Application started" (DI container built, no registration errors), then fails only at the SkiaSharp
  render init (`libfontconfig.so.1` / `libSkiaSharp.so` missing) — a headless-WSL2 display limitation, not a
  code defect.
- **Not verified here:** the interactive GUI click-through (headless WSL, no display) — the plan's manual run
  remains for the user. Static verification (clean compiled-bindings build + DI graph + library call-path
  round-trips) is green.

## Line endings (recommendation only)

No line-ending churn was observed while building this phase (the tree was clean at branch time). The standing
recommendation from earlier phases still applies: a `.gitattributes` with `* text=auto eol=lf` (plus a one-off
`git add --renormalize .`) would prevent CRLF↔LF churn on Windows-path checkouts. Not actioned as part of this
phase.
