# FEATURE-002 · PHASE08 — Post-Quantum (ML-DSA + ML-KEM) page

## Summary

Added a single **Post-Quantum** page to the `Enigma.Cryptography.Desktop` app, surfacing the library's `PQC`
module (`IMLDsaServiceFactory` / `IMLKemServiceFactory`) plus `PemUtils` key serialization. Per the plan this
is one page with two independent sections:

- **ML-DSA — Signatures**:
  - **Security level** selector (ML-DSA-44 / 65 / 87, default 65) and a **Deterministic signing** toggle.
  - **Generate** a key pair via the level-appropriate `CreateDsaNNService(deterministic).GenerateKeyPair()`,
    run on a background thread behind the shared indeterminate overlay (`RunBusyAsync`).
  - **Save / load** public key (`PemUtils.SaveKey` / `LoadKey`, rejecting a private-key file) and private key
    (`PemUtils.SavePrivateKey`, **optionally** AES-256-CBC-encrypted with a masked password + reveal, else
    `PemUtils.SaveKey`; `PemUtils.LoadPrivateKey` with an optional password).
  - **Sign / Verify** — sign with the private key, verify with the public key; result shown inline and via
    InfoBar.
- **ML-KEM — Key Encapsulation**:
  - **Security level** selector (ML-KEM-512 / 768 / 1024, default 768).
  - **Generate** a key pair via `CreateKemNNN().GenerateKeyPair()` (background thread + overlay).
  - **Save / load** public and private keys as PEM (same pattern as ML-DSA).
  - **Encapsulate** with the public key (produces the encapsulation + shared secret) and **Decapsulate** with
    the private key (recovers the shared secret).
- **Data formats** — the ML-DSA message is read/shown in a selectable encoding (UTF-8 / Hex / Base64) and all
  binary values (signatures, encapsulations, shared secrets) as Hex or Base64, via the shared
  `InputEncodingHelper`.

Each family keeps its own key pair in-memory as `AsymmetricKeyParameter` fields on the single page VM. Unlike
PHASE07's RSA (a Keys page + an RSA page bridged by the singleton `RsaKeyStore`), the PQC page is
self-contained — keygen, persistence, and operations all live on one page — so **no shared key-store helper was
needed** (and none was added). The page follows the established grammar: derives from `PageViewModelBase`,
semi-auto `SetProperty` properties, Carbon `SettingsCardExpander` / editors, DI registration (view Transient,
VM Singleton) and a nav item. Keygen and PEM file I/O run behind the overlay (`RunBusyAsync` + `Task.Run`); the
fast sign / verify / encapsulate / decapsulate operations run inline with InfoBar feedback (RSA/OTP-page
precedent). No library code was changed.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/ViewModels/PqcPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/PqcPageView.axaml` (+ `.axaml.cs`)
- `docs/done/FEATURE-002-PHASE08.md` (this file)

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered `IMLDsaServiceFactory` /
  `IMLKemServiceFactory` (singletons) in `AddCryptoFactories`; registered `PqcPageView` (transient) +
  `PqcPageViewModel` (singleton) in `AddPagesAndViewModels`; added `using Enigma.Cryptography.PQC;`.
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the **Post-Quantum**
  (`Icon.atom`) navigation item, after RSA.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE08 status → DONE (the `FEATURE-002` item row stays
  `IN PROGRESS`; PHASE09 remains).

`HomePageViewModel` already lists "Post-quantum (ML-DSA, ML-KEM)" in `Modules` and its `Description`, so it
needed no change.

## Deviations & follow-ups

- **One self-contained page, no shared key store.** The plan calls for a single "PQC page" (contrast PHASE07's
  two-page split). Because all key operations live on one page, the keys are held in private VM fields rather
  than a `RsaKeyStore`-style singleton. This is the narrowest fit and avoids an unnecessary abstraction.
- **Default security levels: ML-DSA-65 and ML-KEM-768 (NIST level 3).** Opinionated choice — the general-
  purpose recommended levels — rather than the smallest. All three levels are selectable; the plan does not
  mandate a default.
- **Operations use the currently-selected level.** The page does not auto-detect a loaded/generated key's
  parameter set (mirrors PHASE07's RSA page, which likewise doesn't infer key size). A level/key mismatch
  surfaces as a friendly InfoBar error via the VM's try/catch; the page description states the level must match
  the keys' level.
- **Deterministic toggle affects signing only.** The flag is passed when constructing the ML-DSA service for
  both sign and verify; it is a no-op for verification (BouncyCastle behavior). No separate verify-time toggle.
- **PEM file dialogs default to `DefaultPathsOptions.Keys`** with a `*.pem` filter and `.pem` default extension;
  suggested names are `mldsa-*.pem` / `mlkem-*.pem`. Same private-key encrypt/reveal UX as PHASE07's Keys page,
  provided independently for each family.
- **No numeric/format editor pre-validation.** Missing keys, empty inputs and bad encodings surface as friendly
  InfoBar warnings / errors (consistent with the app).
- **No new automated app tests** (per the plan). Verified via a throwaway console harness outside the repo (see
  below); no test code was added. The existing library suite still passes.
- **No CRLF / line-ending changes** were made in the touched/created files, and no CRLF↔LF churn was observed.

## Build/test evidence

- **Build**: `dotnet build` (full `Enigma.Cryptography.slnx`) and the Desktop csproj →
  **Build succeeded. 0 Warning(s), 0 Error(s)** (`TreatWarningsAsErrors` on; no `NU1605`). With
  `AvaloniaUseCompiledBindingsByDefault=true`, a bad `{Binding}` path or `x:DataType` mismatch is a build error
  — the clean build confirms every binding in `PqcPageView` resolves against `PqcPageViewModel`, and that
  `Icon.atom` and the Carbon controls/brushes are valid.
- **Library test suite**: `dotnet test src/UnitTests` → **Passed! Failed: 0, Passed: 1344, Skipped: 0**
  (net10.0). Requires `DOTNET_ROOT=/home/jo/.dotnet` for the test apphost to resolve the runtime in this
  environment — an env quirk, not a code issue.
- **Acceptance — sign/verify, encapsulate/decapsulate and keygen→save→load round-trips (in lieu of a headless
  GUI run):** the exact call-paths the VM uses were exercised against the library via a throwaway console
  (`MLDsaServiceFactory` / `MLKemServiceFactory` + `PemUtils`). **ALL CHECKS PASSED**:
  - **ML-DSA (all three levels 44 / 65 / 87)**: keygen → **public PEM** `SaveKey`→`LoadKey` and **encrypted
    private PEM** `SavePrivateKey(pw)`→`LoadPrivateKey(pw)` round-trips → **sign(private) verified by
    verify(public)**, **tampered data rejected**.
  - **ML-KEM (all three levels 512 / 768 / 1024)**: keygen → public + encrypted-private PEM round-trips →
    **encapsulate(public) then decapsulate(private) recovers an identical shared secret**.
- **App start / DI graph**: `dotnet run --project src/Enigma.Cryptography.Desktop` boots the Generic Host and
  logs "Application started" (DI container built, no registration errors — the new `PqcPageViewModel` /
  `PqcPageView` and PQC factories are registered against services that all exist), then fails only at the
  SkiaSharp render init (`libfontconfig.so.1` / `libSkiaSharp.so` missing) — a headless-WSL2 display
  limitation, not a code defect.
- **Not verified here:** the interactive GUI click-through (headless WSL, no display) — the plan's manual run
  remains for the user. Static verification (clean compiled-bindings build + DI graph + library call-path
  round-trips at every level) is green.

## Line endings (recommendation only)

No line-ending churn was observed while building this phase (the tree was clean at branch time). The standing
recommendation from earlier phases still applies: a `.gitattributes` with `* text=auto eol=lf` (plus a one-off
`git add --renormalize .`) would prevent CRLF↔LF churn on Windows-path checkouts. Not actioned as part of this
phase.
