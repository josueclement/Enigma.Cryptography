# FEATURE-002-PHASE02 — Symmetric ciphers (Block + Stream) — DONE

## Summary

Added the two symmetric-cipher pages to `src/Enigma.Cryptography.Desktop`, surfacing the library's
`BlockCiphers` and `StreamCiphers` modules through the shell built in PHASE01. Both pages compose the
library factories **directly** (no shared Tools layer, per the plan), run all crypto off the UI thread
behind the shared progress/cancel overlay (`PageViewModelBase.RunCancellableAsync`), and offer a
**text-or-file** I/O toggle with selectable UTF-8 / Hex / Base64 encodings. No library code was changed.

- **Block Cipher** page: 12 algorithms (AES, Serpent, Camellia, Twofish, Blowfish, DES, Triple DES,
  CAST-128, IDEA, SEED, ARIA, SM4) × 4 modes (ECB / CBC / SIC-CTR / GCM). Padding (PKCS7 / ISO 7816-4 /
  ISO 10126 / X9.23) shows only for the padded modes (ECB / CBC); IV/nonce hides for ECB; a MAC-size
  (bits) editor + optional AAD show only for GCM. Composes all four factories
  (`BlockCipherEngineFactory` + `BlockCipherServiceFactory` + `BlockCipherParametersFactory` +
  `BlockCipherPaddingFactory`).
- **Stream Cipher** page: ChaCha20 (RFC 7539), original ChaCha20, and Salsa20, with key + nonce.
  Composes `StreamCipherServiceFactory`.

**Progress contract (as flagged in PHASE01):** the library reports per-chunk **byte deltas** while the
overlay expects a **0-100 percentage**. The new `Helpers/CipherIo` helper owns that conversion — it knows
the total input size (file length / buffer length) and maps the accumulated deltas to a percentage before
forwarding to the overlay's `IProgress<int>`.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Desktop/`:**
- `Helpers/CipherIo.cs` — shared file-or-text stream plumbing for both cipher pages. Runs a
  `Stream`→`Stream` `CipherOperation` either over a file (`RunFileAsync`, progress + cancel) or an
  in-memory buffer (`RunBufferedAsync`, returns transformed bytes); pushes the library call onto a
  background thread (`Task.Run`); nested `PercentProgress` converts per-chunk byte deltas → 0-100 %.
- `ViewModels/BlockCipherPageViewModel.cs` — derives from `PageViewModelBase`; algorithm/mode/padding
  selectors with dependent visibility (`ShowPadding` / `ShowIv` / `ShowGcmParams`), key/IV/AAD entered in
  a selectable encoding, MAC size, text-or-file I/O, `Encrypt`/`Decrypt` commands, index→factory-method
  dispatch (`BuildService` / `BuildParameters`), and pre-flight validation with per-field error flags.
- `Views/BlockCipherPageView.axaml` / `.axaml.cs` — Carbon `SettingsCardExpander` sections + editors +
  combos; compiled bindings with `x:DataType`.
- `ViewModels/StreamCipherPageViewModel.cs` — derives from `PageViewModelBase`; algorithm selector,
  key/nonce in a selectable encoding, text-or-file I/O, `Encrypt`/`Decrypt` commands.
- `Views/StreamCipherPageView.axaml` / `.axaml.cs` — same structure as the block page, simplified.

**Modified:**
- `ServiceCollectionExtensions.cs` — new `AddCryptoFactories()` registers the five library factories as
  singletons (each later phase extends it); `AddPagesAndViewModels()` now also registers the two page
  views (transient) + view models (singleton).
- `Program.cs`, `App.axaml.cs` — call `AddCryptoFactories()` in both the Generic-Host and the
  designer-fallback service collections.
- `ViewModels/MainWindowViewModel.cs` — added the **Block Cipher** (`Icon.lock_key`) and **Stream
  Cipher** (`Icon.wave_sine`) navigation items.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE02 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| Encrypt→decrypt round-trip per algorithm/mode | ✅ Dry-run reproducing the pages' exact factory composition round-tripped AES across ECB+PKCS7 / CBC+PKCS7 / CBC+X9.23 / SIC-CTR / GCM / GCM+AAD, Triple-DES CBC+ISO7816 (8-byte block), and ChaCha20-RFC7539 / ChaCha20-original / Salsa20 — all recovered the plaintext exactly. The underlying services are also covered by the library suite. |
| GCM tamper → friendly error | ✅ Flipping a byte of GCM ciphertext threw `InvalidCipherTextException: "mac check in GCM failed"`, which the page surfaces via the error InfoBar. |
| Cancel works | ✅ File-mode operations run behind `RunCancellableAsync`'s determinate overlay + Cancel button (shared `ProgressOverlayFactory`); `CancellationToken` is threaded through `CipherIo` into the library `Encrypt/DecryptAsync`, which throws `OperationCanceledException` → handled as a "Cancelled" warning. |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`); no `NU1605`. |
| Existing library tests still pass | ✅ `dotnet test` — 1344 passed, 0 failed. |

## Build / test evidence

- **Build:** `dotnet build` → `Build succeeded. 0 Warning(s), 0 Error(s)`. Compiled bindings
  (`AvaloniaUseCompiledBindingsByDefault=true`) validated every `{Binding}` path on both new views at
  build time.
- **Tests:** `dotnet test` → `Passed! Failed: 0, Passed: 1344, Skipped: 0`.
- **Crypto dry-run:** a scratchpad program composing the factories exactly as `BuildService` /
  `BuildParameters` do reported `ALL CHECKS PASSED` (round-trips per mode + GCM tamper rejection + stream
  ciphers). Not committed — verification aid only, per the plan's "no new automated app tests".
- **Manual run:** `dotnet run --project src/Enigma.Cryptography.Desktop` booted cleanly and ran the main
  window (with the two new nav items constructed) for the full observation window with no exceptions and
  nothing logged at warn/error.

## Deviations & follow-ups

- **Two independent encoding selectors in text mode** (input encoding + output encoding), each UTF-8 / Hex
  / Base64, rather than a single one. Encryption output is binary (naturally Hex/Base64) while its input
  is often UTF-8 text, and vice-versa for decryption; independent selectors let a user round-trip within
  one page. Defaults: input UTF-8, output Base64; key material Hex.
- **Byte-length validation delegated to the library.** The pages validate *presence* of key / IV / nonce
  (and file existence / output path); wrong key or IV/nonce lengths are caught by BouncyCastle and shown
  as a friendly error InfoBar, rather than re-implementing per-algorithm size rules in the UI. Matches the
  reference app's philosophy.
- **AAD shares the key-material encoding selector.** For GCM, the optional AAD is decoded with the same
  encoding as the key/IV (default Hex). A dedicated AAD-encoding selector was judged unnecessary for a
  showcase; revisit if real usage wants text AAD alongside a hex key.
- **Sensitive `byte[]` clearing:** not implemented (plan marks it a non-blocking recommendation). Parsed
  key/IV/nonce/AAD buffers live for the operation and are GC-collected; no explicit zeroing.
- **Test-run environment note (not a code issue):** `dotnet test` / `dotnet run` here required
  `DOTNET_ROOT=/home/jo/.dotnet` for the apphost to locate the runtime. The pre-existing `MTP0001` MSBuild
  advisory from the UnitTests project (VSTest properties under Microsoft.Testing.Platform) is unrelated to
  this phase; `dotnet build` reports 0 warnings.
- **Line endings (recommendation only):** no CRLF/LF churn observed on the new files. If future builds
  surface line-ending noise, consider a repo-level `.gitattributes` `* text=auto eol=lf` rule; not
  actioned as part of this phase.
