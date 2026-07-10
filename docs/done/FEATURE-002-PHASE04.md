# FEATURE-002 · PHASE04 — KDF (PBKDF2 + Argon2) page

## Summary

Added a single **KDF** page to the `Enigma.Cryptography.Desktop` app, surfacing the library's `KDF` module
(PBKDF2 and Argon2) behind one function selector that shows the matching parameter group:

- **PBKDF2** — key size (bytes), iterations (default **600,000**, OWASP 2023). Password + salt.
- **Argon2** — key size (bytes), iterations (time cost, default 10), parallelism (default 4), memory as a
  power of two (default 16 → 64 MiB), variant (Argon2d / Argon2i / **Argon2id** default) and version
  (1.0 / **1.3** default). Password + salt.

The password is entered masked (with a *Reveal password* toggle); the salt is entered in a selectable
encoding (UTF-8 / Hex / Base64) and can be filled from the secure random generator via a **Generate** button
(salt size configurable, default 16 bytes). The derived key is shown as Hex or Base64.

The page composes the library factories directly (`IPbkdf2ServiceFactory` / `IArgon2ServiceFactory`, per the
no-shared-layer decision) and reuses the established page infrastructure: `PageViewModelBase.RunBusyAsync`
for the busy-guard + **indeterminate** overlay + InfoBar feedback, and `InputEncodingHelper` for the salt/
output text↔bytes conversion. Because the library KDF API is a synchronous `byte[]` operation with no
progress/cancellation, the (potentially slow, memory-hard) derivation runs off the UI thread via `Task.Run`
behind the indeterminate overlay — this is the first page to use `RunBusyAsync` rather than the streaming
`RunCancellableAsync`. The Argon2 password bytes are cleared in a `finally` after derivation.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/ViewModels/KdfPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/KdfPageView.axaml` (+ `.axaml.cs`)

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered `IPbkdf2ServiceFactory` /
  `IArgon2ServiceFactory` (singletons) in `AddCryptoFactories`; registered `KdfPageView` (transient) +
  `KdfPageViewModel` (singleton) in `AddPagesAndViewModels`; added `using Enigma.Cryptography.KDF;`.
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the **KDF** (`Icon.password`)
  navigation item.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE04 status → DONE (the `FEATURE-002` item row stays
  `IN PROGRESS`; phases 05–09 remain).

`HomePageViewModel.Modules` already lists the full planned roadmap, so it needed no change.

## Deviations & follow-ups

- **Password masking uses a plain Avalonia `TextBox`, not a Carbon editor.** The plan's default is "passwords
  masked (`PasswordChar`)", but `Carbon.Avalonia.Desktop`'s `TextEditor` exposes no `PasswordChar`. Used a
  standard `TextBox` (`PasswordChar="●"`, `RevealPassword` bound to a *Reveal password* checkbox) with a
  SemiBold label above it — this matches the existing "label + control" grammar already used for the
  ComboBoxes on these pages. Password validation shows a small error `TextBlock`
  (`SystemFillColorCriticalBrush`) instead of the editor's built-in `ValidationErrorMessage`.
- **Password is treated as a UTF-8 string** for both functions. PBKDF2's library API already takes a
  `string` (UTF-8 internally); for Argon2 (`byte[]` API) the VM encodes the same password as UTF-8. No
  per-encoding selector on the password (it is a human password); the **salt** keeps the UTF-8/Hex/Base64
  selector so known test vectors can be reproduced.
- **No numeric range pre-validation.** Key size / iterations / parallelism / memory bind through Carbon
  `IntEditor`s; out-of-range values (e.g. `size <= 0`, or an Argon2 memory/parallelism combination BC
  rejects) surface as a friendly InfoBar error via the library's own `ArgumentException`, rather than
  duplicating the library's validation in the VM. Empty salt is permitted (decodes to an empty array) so
  fixed-salt vectors work.
- **No new automated app tests** (per the plan). See evidence below for how the acceptance criterion was
  verified without a GUI.
- **No CRLF / line-ending issues** observed in the touched/created files.

## Build/test evidence

- **Build**: `dotnet build src/Enigma.Cryptography.Desktop` → **Build succeeded. 0 Warning(s), 0 Error(s)**
  (`TreatWarningsAsErrors` on; no `NU1605`). One transient warning during development
  (`TextBox.Watermark` obsolete → switched to `PlaceholderText`) was fixed before completion.
- **Library test suite**: `dotnet test src/UnitTests` → **Passed! Failed: 0, Passed: 1344, Skipped: 0**
  (net10.0). Requires `DOTNET_ROOT=/home/jo/.dotnet` for the test apphost to resolve the runtime in this
  environment — an env quirk, not a code issue.
- **Acceptance — "derivation produces stable output for fixed inputs"**: the GUI cannot run headless here,
  so the page's exact call-path (factory → `EncodingExtensions` decode/encode → parameter mapping) was
  exercised against the library's own known KDF vectors via a throwaway console app:
  - **PBKDF2** (`size 32`, UTF-8 password `d376e1f90da29a92`, Hex salt `c96c…9804`, `50 000` iters) →
    `020bdd77…5fa699` — **exact match** to `src/UnitTests/KDF/pbkdf2.csv`, and byte-identical across two
    calls (stable/deterministic).
  - **Argon2id** (`size 32`, `iters 3`, `parallelism 4`, `memoryPowOfTwo 5`, variant index 2 → `0x02`,
    version index 1 → `0x13`) → `03aab965…6d0c2e` — **exact match** to `Argon2IdTests.cs`, confirming the
    VM's variant/version dropdown-index → BouncyCastle-constant mapping is correct.
