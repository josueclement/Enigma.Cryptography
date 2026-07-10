# FEATURE-002 · PHASE03 — Hashing & HMAC pages

## Summary

Added two new pages to the `Enigma.Cryptography.Desktop` app, surfacing the library's `Hash` and `Hmac`
modules:

- **Hash** page — MD5 / SHA-1 / SHA-256 / SHA-512 / SHA-3 (with a 224/256/384/512 bit-length selector shown
  only for SHA-3). Input from a text box (UTF-8 / Hex / Base64) or streamed from a file; the digest is shown
  as Hex or Base64. Defaults to SHA-256 rather than leading with MD5.
- **HMAC** page — HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512. Secret key entered in a selectable encoding
  (UTF-8 / Hex / Base64); input from text or a file; code shown as Hex or Base64. Defaults to HMAC-SHA256.

Both pages compose the library factories directly (`IHashServiceFactory` / `IHmacServiceFactory`) and reuse
the established page infrastructure: `PageViewModelBase.RunCancellableAsync` for the busy-guard + determinate
progress overlay + Cancel + InfoBar feedback, and `InputEncodingHelper` for text↔bytes conversion. A new
`DigestIo` helper provides the stream→digest file-or-text plumbing (the digest analogue of the existing
`CipherIo`), running the library work off the UI thread via `Task.Run` and converting the library's per-chunk
byte deltas into the 0–100 % the overlay expects. Since a digest is small, the output is always a read-only
text box (Hex/Base64) — there is no output-file surface.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/Helpers/DigestIo.cs` — stream→digest file/buffer plumbing + percent-progress.
- `src/Enigma.Cryptography.Desktop/ViewModels/HashPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/HashPageView.axaml` (+ `.axaml.cs`)
- `src/Enigma.Cryptography.Desktop/ViewModels/HmacPageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/HmacPageView.axaml` (+ `.axaml.cs`)

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered
  `IHashServiceFactory`/`IHmacServiceFactory` (singletons) in `AddCryptoFactories`; registered the two views
  (transient) + view models (singleton) in `AddPagesAndViewModels`.
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the **Hash** (`Icon.hash`) and
  **HMAC** (`Icon.fingerprint`) navigation items.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE03 status → DONE.

`HomePageViewModel.Modules` already lists "Hashing & HMAC" (it enumerates the full planned roadmap), so it
needed no change.

## Deviations & follow-ups

- **Hash default algorithm**: the plan didn't specify a default; chose **SHA-256** (not the first list entry,
  MD5) so the app doesn't nudge users toward a broken hash. Low-impact, reversible.
- **No output-file surface** on these pages (unlike the cipher pages): a digest/MAC is small, so it is always
  rendered as Hex/Base64 text per the plan ("hex/Base64 digest output"). File mode therefore has an input
  picker only.
- **Minor intra-project duplication**: `DigestIo.PercentProgress` mirrors the private `CipherIo.PercentProgress`.
  Kept the phase additive (no edits to committed PHASE02 code); a future refactor could hoist a shared
  percent-progress adapter if a third consumer appears. Not blocking.
- **No CRLF/line-ending issues** observed in the touched/created files.

## Build/test evidence

- **Build**: `dotnet build` → **Build succeeded. 0 Warning(s), 0 Error(s)** (`TreatWarningsAsErrors` on; no
  `NU1605`).
- **Library test suite**: `dotnet test` → **Passed! Failed: 0, Passed: 1344, Skipped: 0** (net10.0). Requires
  `DOTNET_ROOT=/home/jo/.dotnet` for the test apphost to resolve the runtime in this environment — an env
  quirk, not a code issue.
- **Known-vector spot check** (acceptance criterion): a throwaway harness reproduced each page's exact
  index→factory dispatch (and the SHA-3 bit-length mapping) and confirmed all outputs against NIST/RFC
  vectors — MD5/SHA-1/SHA-256/SHA-512 and SHA3-224/256/384/512 of `"abc"`; HMAC-SHA1/256/512 of RFC 4231
  case 2 (`key="Jefe"`), sync and async-stream. Also confirmed `DigestIo` produces an identical SHA-256 for
  the buffered vs. file paths. **All 13 checks passed.** (Harness lived in the session scratchpad; not
  committed.)
- **Interactive GUI run**: deferred to the user — the Avalonia desktop app needs a display, unavailable in
  this headless build environment. The plan's manual walkthrough (pick each page, happy path + a cancel/error
  case) should be exercised there; the dispatch, I/O parity, and DI/nav wiring are otherwise verified above
  (clean build + spot check).
