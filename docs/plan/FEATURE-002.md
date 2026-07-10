# FEATURE-002 — Avalonia desktop app (all library functionality)

**Status: IN PROGRESS** · Multi-phase (9) · Build first (before FEATURE-003) · New end-user app, no library changes

## Context

`Enigma.Cryptography` (v4.4.0) ships only the library + `UnitTests`; it is DI-agnostic (factories are
`new`-ed) and exposes BouncyCastle types directly, so it has no interactive front end. This feature adds an
**Avalonia 12 desktop GUI** — `src/Enigma.Cryptography.Desktop` — that surfaces **every** library module
through one page per module, modelled on the sibling `Enigma.Cryptography.DataEncryption.Desktop`
(Avalonia 12 + Carbon.Avalonia.Desktop + PhosphorIcons + CommunityToolkit.Mvvm + NLog + Generic Host,
Carbon `NavigationView` shell with a DI page factory, overlay/progress/cancel/InfoBar patterns). The app
demonstrates **direct** library usage (see the no-shared-layer decision below). The CLI counterpart is
planned separately as **FEATURE-003**.

## Confirmed decisions (from the requirements interview)

- **Same repo, new project**: `src/Enigma.Cryptography.Desktop` added to `Enigma.Cryptography.slnx`,
  referencing the library via **`ProjectReference`** (dogfooding).
- **No shared orchestration/Tools layer**: the Desktop app calls the library factories directly and owns
  its own thin internal helpers. (Trade-off: crypto-wiring logic is duplicated with FEATURE-003's CLI —
  accepted, as each app is a direct-usage showcase.)
- **One page per module**, with algorithm/mode/variant/options as **in-page selectors** (dropdowns +
  show/hide option groups per selection) — not one page per operation.
- **Hybrid, per-operation I/O**: file pickers + progress bar + cancel for stream operations
  (block/stream ciphers, file hash/HMAC); text/hex boxes for small-data operations (encoding, KDF, OTP,
  padding, RSA/PQC on small payloads); a **text↔file toggle** where both make sense. Binary output shown
  as hex/Base64 or written to file.
- **All modules in scope**, including `Extensions` (surfaced as a developer-oriented **Stream Tools** page:
  build/inspect length-value & tag-length-value containers, typed read/write), plus dedicated
  **Random bytes**, **Padding**, and **Key & certificate file I/O** surfaces.
- **No new automated app tests**: per-phase verification is a clean build + a manual run/dry-run of the
  delivered pages (see *Verification*). The existing library test suite must still pass.
- **Documentation**: GUI docs are **minimal** (a short section in the root README); the thorough
  command/exit-code reference belongs to the CLI (FEATURE-003). GUI docs land in PHASE09.

## House conventions applied (no need to ask)

- **avalonia (12)**: target `net10.0`, `OutputType WinExe`; `Program.Main` `[STAThread]` runs
  `BuildAvaloniaApp().StartWithClassicDesktopLifetime(args)`; Generic Host built before Avalonia starts
  and stored statically (mirror reference's `Program.AppHost`); `.WithInterFont()`, `.WithDeveloperTools()`
  in `#if DEBUG`; compiled bindings ON (`AvaloniaUseCompiledBindingsByDefault=true`) with `x:DataType` on
  every view/`DataTemplate` root.
- **carbon-avalonia-desktop**: base `<FluentTheme/>` in `Application.Styles` + Carbon dictionary as a
  `ResourceInclude` in `Application.Resources`; `AddCarbonServices()` registers the six Carbon services as
  singletons; register `ContentDialog`/`Overlay`/`InfoBar` host controls once in
  `OnFrameworkInitializationCompleted` (`RegisterHost` + `SetStorageProvider`); shell uses `NavigationView`;
  pages use `SettingsCardExpander`, editors (`TextEditor`/`IntEditor`/…), and the Carbon `{DynamicResource}`
  brushes.
- **communitytoolkit-mvvm**: ViewModels derive from `ObservableObject`; semi-auto properties
  `public T X { get; set => SetProperty(ref field, value); }`; explicit `RelayCommand`/`AsyncRelayCommand`
  initialized in the constructor; **no source generators** (matches the reference, which uses manual
  `SetProperty`).
- **phosphor-icons-avalonia**: nav icons via `IconService.CreateGeometry(Icon.x, IconType.regular)`; window
  icon via an `AppIconHelper` (`IconService.CreateDrawingImage(...)` → multi-size icon), mirror reference.
- **dotnet-solution-setup**: `LangVersion 14`, `Nullable enable`, `ImplicitUsings disable`,
  `TreatWarningsAsErrors true`; keep the `.slnx` solution format.
- **dotnet-async**: crypto stream work off the UI thread (`Task.Run`), `IProgress<int>` (per-chunk deltas)
  + `CancellationToken` threaded through, UI updated only via the progress callback / after `await`.
- **dev-workflow**: one branch per phase from current `HEAD`, per-phase `docs/done/FEATURE-002-PHASENN.md`,
  progress table + commit message per phase, Definition of Done.

## Defaults applied (low-impact)

- Packages mirror the reference: `Avalonia` / `Avalonia.Desktop` / `Avalonia.Themes.Fluent` /
  `Avalonia.Fonts.Inter` **12.0.5**, `AvaloniaUI.DiagnosticsSupport` 2.2.3 (Debug-only via conditional
  `IncludeAssets`/`PrivateAssets`), `CommunityToolkit.Mvvm` 8.4.x, `Carbon.Avalonia.Desktop` 0.2.0,
  `PhosphorIconsAvalonia` 1.2.0, `Microsoft.Extensions.Hosting`, `NLog` + `NLog.Extensions.Logging`.
- Per-user `config.json` (theme + default paths for files/keys) under `%AppData%/…`, bound via the options
  pattern; theme toggle persisted — mirror reference's `ConfigurationSetup` + `DefaultPathsOptions`.
- **TOTP provisioning = otpauth URI text build/parse only, no QR image** (no QR library in the stack).
- Passwords masked (`PasswordChar`); private keys via `PemUtils` (optional password encryption, default
  `AES-256-CBC`); certificates via `X509Utils` (PEM/DER/PFX).
- One in-flight operation per page (`IsBusy` guard). English-only; Fluent-default accessibility. No
  installer; GUI runs via `dotnet run`.
- Input-encoding helper (hex/Base64/UTF-8 ↔ bytes) built on the library's `EncodingExtensions`.

## Known integration risk (resolve in PHASE01)

`Carbon.Avalonia.Desktop` depends **transitively on `Enigma.Cryptography`**. The local `ProjectReference`
(4.4.0) must satisfy/override that transitive package **without an `NU1605` downgrade** — otherwise
`TreatWarningsAsErrors` fails the build. Confirm the versions reconcile (local ≥ Carbon's required), and if
needed pin an explicit `PackageReference`/`ProjectReference` precedence.

## Phase breakdown

Each phase adds its page(s) as `Views/*PageView.axaml(.cs)` + `ViewModels/*PageViewModel.cs`, registers the
view (Transient) + VM (Singleton) in `AddPagesAndViewModels()`, and adds a `NavigationItem` in
`MainWindowViewModel`. Every crypto page follows the reference's overlay/progress/cancel/InfoBar flow.

### PHASE01 — Scaffolding & shell — Status: DONE
- **New project** `src/Enigma.Cryptography.Desktop/…csproj` (net10.0, WinExe, conventions above,
  `ProjectReference` → library); add to `Enigma.Cryptography.slnx`. **Resolve the Carbon transitive-version
  risk.**
- `Program.cs` (Generic Host + Avalonia classic lifetime), `App.axaml`/`App.axaml.cs` (theme merge, host
  registration, persisted theme, window icon), `Views/MainWindow.axaml(.cs)` (nav rail + `ContentControl` +
  host controls + quit-confirm dialog), `ViewModels/MainWindowViewModel.cs` (DI page factory, nav items,
  theme toggle).
- `ServiceCollectionExtensions` (`AddAppConfiguration`/`AddCarbonServices`/`AddPagesAndViewModels`);
  `Models/DefaultPathsOptions.cs`; `ConfigurationSetup.cs`; NLog config.
- Reusable infrastructure: `Helpers/FileDropHelper.cs`, `Controls/ProgressOverlayCard`(+ `.axaml`) +
  `Helpers/ProgressOverlayFactory.cs`, `Helpers/AppIconHelper.cs`, `Helpers/InputEncodingHelper.cs`
  (hex/Base64/UTF-8 ↔ bytes), and a small base VM/utility for the busy/overlay/InfoBar pattern.
- `Views/HomePageView` (landing/About page describing the app).
- **Acceptance**: solution builds with zero warnings; app launches, nav shows Home, theme toggle persists;
  no `NU1605`; existing library tests still pass.

### PHASE02 — Symmetric ciphers — Status: DONE
- **Block Cipher** page: algorithm (AES/Serpent/Camellia/Twofish/Blowfish/DES/3DES/CAST-128/IDEA/SEED/
  ARIA/SM4) × mode (ECB/CBC/SIC-CTR/GCM) × padding (for ECB/CBC: PKCS7/ISO7816-4/ISO10126/X9.23); key,
  IV/nonce, GCM MAC size + optional AAD; file-or-text I/O; encrypt/decrypt; progress + cancel. Composes the
  4 factories directly (`BlockCipherEngineFactory` + `BlockCipherServiceFactory` +
  `BlockCipherParametersFactory` + `BlockCipherPaddingFactory`).
- **Stream Cipher** page: ChaCha20 / ChaCha20-RFC7539 / Salsa20; key, nonce; file-or-text; encrypt/decrypt;
  progress + cancel.
- **Acceptance**: encrypt→decrypt round-trip works per algorithm/mode (manual); GCM tamper → friendly
  error; cancel works; build clean.

### PHASE03 — Hashing & HMAC — Status: DONE
- **Hash** page: MD5/SHA-1/SHA-256/SHA-512/SHA-3 (bit length 224/256/384/512); file-or-text; hex/Base64
  digest output; progress + cancel.
- **HMAC** page: SHA1/256/512; key input; file-or-text; hex/Base64 output; progress + cancel.
- **Acceptance**: known-vector spot check (manual); build clean.

### PHASE04 — KDF — Status: TODO
- **KDF** page with PBKDF2 (size, password, salt, iterations — default 600 000) and Argon2 (size, password,
  salt, iterations, parallelism, memory pow-of-two, variant d/i/id, version) selectable; derived-key output
  hex/Base64; salt can be generated via the Random helper.
- **Acceptance**: derivation produces stable output for fixed inputs (manual); build clean.

### PHASE05 — Encoding & utilities — Status: TODO
- **Data Encoding** page: Base64 / Hex / Base32 encode & decode (text-or-file).
- **Random Bytes** page: size → hex/Base64/file (`RandomUtils.GenerateRandomBytes`).
- **Padding** page: None/PKCS7/ISO7816-4/ISO10126/X9.23, block size, pad/unpad (hex I/O).
- **Stream Tools** page (Extensions): build & inspect length-value / tag-length-value containers and typed
  values (developer-oriented).
- **Acceptance**: encode→decode and pad→unpad round-trips (manual); build clean.

### PHASE06 — OTP — Status: TODO
- **OTP** page: HOTP generate/verify; TOTP generate/verify/remaining-seconds; secret generation; otpauth
  URI build & parse. Selectors for digits (4–9), period, algorithm (SHA1/256/512), issuer/account. Composes
  `HmacServiceFactory`→`HotpServiceFactory`→`TotpServiceFactory` + `OtpProvisioning`.
- **Acceptance**: RFC spot-check code; URI build↔parse round-trip (manual); build clean.

### PHASE07 — Asymmetric: Keys & RSA — Status: TODO
- **Keys** page: generate RSA key pair (size), save/load PEM public & private keys (optional password
  encryption) via `PublicKeyServiceFactory` + `PemUtils`.
- **RSA** operations page: encrypt/decrypt (PKCS#1) and sign/verify (SHA1/256/384/512withRSA) using loaded
  keys; small-data text/hex I/O.
- **Acceptance**: keygen→save→load→encrypt→decrypt and sign→verify round-trips (manual); build clean.

### PHASE08 — PQC — Status: TODO
- **PQC** page: ML-DSA (44/65/87; keygen/sign/verify; deterministic toggle) and ML-KEM (512/768/1024;
  keygen/encapsulate/decapsulate), with key persistence (PEM). Uses `MLDsaServiceFactory` /
  `MLKemServiceFactory`.
- **Acceptance**: sign→verify and encapsulate→decapsulate round-trips per level (manual); build clean.

### PHASE09 — X.509 — Status: TODO
- **X.509** page: generate self-signed certificate; create & verify CSR; issue certificate from CSR;
  validate chain; inspect certificate (`CertificateInfo`); load/save PEM & DER; import/export PFX. Uses
  `X509CertificateServiceFactory` + `X509Utils`. Subject/issuer DN, validity dates, key-usage flags, CA
  flag, SANs as inputs.
- **Docs**: add the minimal GUI section to the repo root `README.md` (what the app is, how to run it,
  page list).
- **Acceptance**: self-signed→inspect, CSR→issue→validate-chain flows work (manual); full build clean;
  library test suite green; item flips to DONE.

## Suggested branches (created later by `/build`, from current HEAD)
- `feature/feature-002-phase01-desktop-scaffolding`
- `feature/feature-002-phase02-symmetric`
- `feature/feature-002-phase03-hashing`
- `feature/feature-002-phase04-kdf`
- `feature/feature-002-phase05-encoding-utils`
- `feature/feature-002-phase06-otp`
- `feature/feature-002-phase07-keys-rsa`
- `feature/feature-002-phase08-pqc`
- `feature/feature-002-phase09-x509`

## Verification (per phase — in lieu of automated app tests)
1. `dotnet build` — **zero warnings** (`TreatWarningsAsErrors`); no `NU1605`.
2. Existing library suite still passes (`dotnet run --project src/UnitTests` / `dotnet test`).
3. **Manual run** (`dotnet run --project src/Enigma.Cryptography.Desktop`): exercise each new page's happy
   path + one error/cancel case; round-trip where applicable (encrypt→decrypt, encode→decode, pad→unpad,
   sign→verify, keygen→save→load, encapsulate→decapsulate, URI build↔parse).
4. Roadmap + this plan's phase status updated; `docs/done/FEATURE-002-PHASENN.md` written.

## Notes / follow-ups
- Cross-app duplication with FEATURE-003 is expected (no shared layer). If it becomes painful, a future
  shared library is a candidate refactor — track separately, don't retrofit mid-feature.
- Sensitive `byte[]` clearing (keys/passwords) is a **recommendation** where feasible; not blocking.
- **Line endings (recommendation only):** if a build surfaces CRLF↔LF churn, note it in that phase's
  completion doc; do not normalize as part of this feature.
