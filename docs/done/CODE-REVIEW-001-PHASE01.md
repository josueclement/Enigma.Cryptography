# CODE-REVIEW-001-PHASE01 — [High] Desktop: bound state mutated off the UI thread (completion)

## Summary

Fixed the High-severity finding that several Desktop async load/import paths mutated
ViewModel-bound (`ObservableObject`) state *inside* `Task.Run` — i.e. on a worker thread —
rather than after awaiting the work back on the UI thread. Applied the codebase's existing
counter-example pattern consistently across all three affected ViewModels: each `Task.Run`
body now **returns** the loaded value, and the bound-state assignment (and the
`Update*KeyStatus()` / `SetLoadedCertificate` / `RsaKeyStore.Set*` calls that raise change
notifications) happens **after** the `await`, on the captured UI-thread synchronization context.

This removes the cross-thread mutation of observable properties (`HasPublicKey`,
`Has*Key`, `*StatusText`, `CertificatePemText`, `CertificateInfoText`, etc.) and of the
shared `RsaKeyStore.Changed` handlers (`KeysPageViewModel.UpdateKeyStatus` and
`RsaPageViewModel.UpdateKeyStatus`), which previously ran on the `Task.Run` worker thread.

## Files/modules touched

- **Modified:** `src/Enigma.Cryptography.Desktop/ViewModels/KeysPageViewModel.cs`
  — `LoadPublicKeyAsync`, `LoadPrivateKeyAsync` (2 paths). The `RsaKeyStore.SetPublicKey` /
  `SetPrivateKey` calls (which fan out to both `KeysPageViewModel` and `RsaPageViewModel`
  `Changed` handlers) now run on the UI thread.
- **Modified:** `src/Enigma.Cryptography.Desktop/ViewModels/PqcPageViewModel.cs`
  — `LoadDsaPublicKeyAsync`, `LoadDsaPrivateKeyAsync`, `LoadKemPublicKeyAsync`,
  `LoadKemPrivateKeyAsync` (4 paths).
- **Modified:** `src/Enigma.Cryptography.Desktop/ViewModels/X509PageViewModel.cs`
  — `LoadCertificatePemAsync`, `LoadCertificateDerAsync` (via `SetLoadedCertificate`),
  `ImportPfxAsync` (3 paths).
- **Created:** `docs/done/CODE-REVIEW-001-PHASE01.md` (this record).
- **Modified:** `docs/roadmap.md` (CODE-REVIEW-001 → IN PROGRESS, PHASE01 → DONE),
  `docs/plan/CODE-REVIEW-001.md` (PHASE01 status → DONE).

Total: 8 load/import paths across 3 ViewModels. No public API changed; no changes to the core
library, CLI, or tests.

## Deviations & follow-ups

- **Fix approach chosen: return-then-assign, not `Dispatcher`.** The plan offered two options
  (return the value and assign after `await`, *or* marshal writes via
  `Dispatcher.UIThread.Post`/`InvokeAsync`). The return-then-assign form was used because it is
  exactly the pattern the correct counter-examples already use (`GenerateAsync`,
  `GenerateSelfSignedAsync`, `GenerateCsrAsync`, `GenerateDsaKeyPairAsync`,
  `GenerateKemKeyPairAsync`) and there is **no** `Dispatcher` usage anywhere in the Desktop app
  today. This keeps the whole app on one idiom.
- **No automated test added — deliberately, and within scope.** Verifying "runs on the UI
  thread" requires a headless Avalonia harness, and the test project (`UnitTests`) references
  only the core library — it has no Desktop reference or ViewModel test infrastructure.
  Standing up that harness is explicitly the scope of **PHASE10** ("CLI and Desktop are
  entirely untested … Desktop ViewModels (testable) have no tests"). Pulling it into PHASE01
  would breach scope discipline. Correctness of this phase is instead established by inspection
  against the established counter-example pattern, plus a clean build and the full existing
  suite passing. When PHASE10 adds the Desktop test harness, these load paths are the natural
  first regression targets.
- **Pre-existing `MTP0001` info-warning** emitted by the test SDK during `dotnet test`
  (VSTest-specific properties ignored under Microsoft.Testing.Platform in `UnitTests.csproj`).
  Not introduced by this phase and not a compiler warning; it is build/test hygiene that
  belongs to PHASE09/PHASE10. No action taken here.
- **Line endings (CRLF):** no line-ending churn observed in this dev's diff; nothing to report.

## Build/test evidence

- **Build:** `dotnet build` → **Build succeeded, 0 Warning(s), 0 Error(s)** across all four
  projects (core library net8.0 + netstandard2.0, CLI, Desktop, UnitTests). The Desktop project
  has `TreatWarningsAsErrors=true`, so the clean Desktop build is a meaningful gate.
- **Tests:** `dotnet test` → **Passed! Failed: 0, Passed: 1344, Skipped: 0, Total: 1344**
  (UnitTests, net10.0). No new tests added (see *Deviations & follow-ups*); the existing suite
  is unaffected and green.
- **Acceptance criteria (from the plan's PHASE01 recommended fix):**
  - All three ViewModels no longer mutate bound state inside `Task.Run` — verified by reading
    each of the 8 edited paths: the `Task.Run` body returns the loaded value and every
    bound-state write / status-update / key-store `Set*` call sits after the `await`.
  - The same pattern is applied consistently across `KeysPageViewModel`, `PqcPageViewModel`,
    and `X509PageViewModel`, matching the existing Generate* counter-examples.
