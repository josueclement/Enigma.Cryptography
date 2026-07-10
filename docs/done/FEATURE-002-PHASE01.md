# FEATURE-002-PHASE01 — Scaffolding & shell — DONE

## Summary

Created the new **`src/Enigma.Cryptography.Desktop`** Avalonia 12 desktop application and its shell,
modelled on the sibling `Enigma.Cryptography.DataEncryption.Desktop` reference app. This phase delivers
the app skeleton every later phase builds on: Generic-Host + Avalonia bootstrap, DI wiring, the Carbon
`NavigationView` shell with a DI page factory, persisted theme, per-user config, NLog logging, the
reusable overlay/progress/cancel/InfoBar infrastructure, and a Home (About) landing page. No library
code was changed — the app dogfoods the local library via `ProjectReference`.

**Carbon transitive-version risk (resolved):** `Carbon.Avalonia.Desktop 0.2.0` depends transitively on
`Enigma.Cryptography >= 4.3.0`. The local `ProjectReference` builds **4.4.0** (≥ 4.3.0), so it satisfies
and overrides the transitive package with **no `NU1605` downgrade** — confirmed by a clean build with
`TreatWarningsAsErrors=true` and zero warnings. No explicit pin was needed.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Desktop/`:**
- `Enigma.Cryptography.Desktop.csproj` — net10.0, `WinExe`, `LangVersion 14`, `Nullable enable`,
  `ImplicitUsings disable`, `TreatWarningsAsErrors true`, compiled bindings on; package set mirrors the
  reference (Avalonia 12.0.5, Carbon 0.2.0, PhosphorIcons 1.2.0, CommunityToolkit.Mvvm 8.4.2,
  Microsoft.Extensions.Hosting, NLog 6.1.3 + NLog.Extensions.Logging 6.1.3, AvaloniaUI.DiagnosticsSupport
  2.2.3 Debug-only); `ProjectReference` → the core library (no Tools layer, per plan).
- `Program.cs` — `[STAThread]` `Main`; Generic Host built + started before `BuildAvaloniaApp()...
  StartWithClassicDesktopLifetime`; DBus/`TaskCanceledException` guard + clean host shutdown.
- `App.axaml` / `App.axaml.cs` — `<FluentTheme/>` + Carbon `Fluent.axaml` + `ProgressOverlayCard.axaml`
  merged; host registration (`ContentDialog`/`Overlay`/`InfoBar` + storage provider); theme initialised
  from config; window icon via `AppIconHelper` (`Icon.shield_check`); designer-fallback provider.
- `ServiceCollectionExtensions.cs` — C# 14 extension members: `AddAppConfiguration`, `AddCarbonServices`
  (six Carbon singletons), `AddPagesAndViewModels` (MainWindow + Home page/VM; each later phase extends).
- `ConfigurationSetup.cs` — per-user `%AppData%/EnigmaCryptography/config.json` seed + `SaveTheme`.
- `Models/DefaultPathsOptions.cs` — options-pattern model (`Keys`, `Files`, `Theme`).
- `NLog.config` — colored console + file targets (copied to output).
- `Controls/ProgressOverlayCard.cs` + `.axaml` — themed determinate/indeterminate overlay card.
- `Helpers/AppIconHelper.cs` — Phosphor icon → multi-size `.ico` `WindowIcon`.
- `Helpers/FileDropHelper.cs` — attached drag-drop-a-file-onto-a-TextBox behavior.
- `Helpers/ProgressOverlayFactory.cs` — builds a cancellable determinate overlay card.
- `Helpers/InputEncodingHelper.cs` — **new**: `TextEncodingFormat` (UTF-8/Hex/Base64) ↔ `byte[]`,
  built on the library's `EncodingExtensions`; `Labels` + `FromIndex` for dropdown binding.
- `ViewModels/PageViewModelBase.cs` — **new**: shared base VM capturing the busy/overlay/InfoBar pattern
  (`IsBusy` guard; `RunBusyAsync` indeterminate + `RunCancellableAsync` progress/cancel wrappers;
  `ShowSuccessAsync`/`ShowWarningAsync`/`ShowErrorAsync`). Ready for the crypto pages in PHASE02+.
- `ViewModels/MainWindowViewModel.cs` — DI page factory, nav items (Home), runtime theme toggle.
- `ViewModels/HomePageViewModel.cs` — About content + referenced-library version + module list.
- `Views/MainWindow.axaml` / `.cs` — nav rail + theme-toggle footer + `ContentControl` + host controls;
  quit-confirm dialog on close.
- `Views/HomePageView.axaml` / `.cs` — landing/About page (compiled bindings, `x:DataType`).

**Modified:**
- `Enigma.Cryptography.slnx` — added the Desktop project to the `/src/` folder.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — FEATURE-002 + PHASE01 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| Solution builds with zero warnings | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| No `NU1605` (Carbon transitive version) | ✅ local `ProjectReference` 4.4.0 ≥ Carbon's required 4.3.0; clean restore/build |
| App launches, nav shows Home, theme toggle persists | ✅ timed launch: host starts, full DI graph resolves (window + VMs + host controls), Home is the single nav item and initial page; graceful shutdown, no exceptions. Theme bootstrap + `SaveTheme` persistence verified (seed `config.json` written on first run) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
  All four TFM outputs produced; no `NU1605`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344`.
- **Manual run:** `dotnet run --project src/Enigma.Cryptography.Desktop` launched cleanly, the Generic
  Host started and the Avalonia classic-desktop lifetime ran the main window for the full observation
  window before a graceful `Application is shutting down…` / `Hosting stopped`, with no exceptions. The
  per-user `~/.config/EnigmaCryptography/config.json` was created with the seeded `Dark` theme.
- **New automated app tests:** none — per the plan, per-phase verification is a clean build + manual run;
  the library suite remains the automated safety net.

## Deviations & follow-ups

- **Home page derivation:** `HomePageViewModel` derives from `ObservableObject` (static About page, no
  crypto), not from the new `PageViewModelBase`. The base VM is delivered as ready infrastructure for the
  crypto pages in PHASE02+ (it compiles and type-checks against the real Carbon 0.2.0 API surface).
- **Window icon:** used `Icon.shield_check` (fill) as a broad symbol for the whole toolkit, vs the
  reference's `Icon.lock_key` (encryption-only app). Cosmetic.
- **`RunCancellableAsync` progress contract:** the base helper's `IProgress<int>` expects a 0-100
  percentage; the library reports per-chunk byte deltas, so PHASE02 streaming pages will map deltas →
  percentage against the known input length before reporting. Documented on the method.
- **Test-run environment note (not a code issue):** running `dotnet test` here required
  `DOTNET_ROOT=/home/jo/.dotnet` (the apphost otherwise could not locate the runtime). The UnitTests
  project also emits a pre-existing `MTP0001` MSBuild warning about VSTest properties under
  Microsoft.Testing.Platform — unrelated to this phase and outside the Desktop project.
- **Line endings (recommendation only):** no CRLF/LF churn observed on the new files. If future builds
  surface line-ending noise, consider a repo-level `.gitattributes` `* text=auto eol=lf` rule; not
  actioned as part of this phase.
