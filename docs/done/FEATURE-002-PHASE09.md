# FEATURE-002-PHASE09 — X.509 certificates page — DONE

Final phase of the Avalonia desktop app. Adds the **X.509** page and the minimal GUI docs; the whole
FEATURE-002 item is now complete.

## Summary

A single **X.509** page presents a small end-to-end PKI workflow that surfaces every operation of the
library's X.509 module:

- **Generate self-signed certificate** from subject DN, validity (days), RSA key size, signature algorithm,
  key-usage flags, CA flag (BasicConstraints), and comma-separated DNS SANs. The generated certificate
  doubles as the CA for issuance.
- **Inspect** the certificate (`X509Utils.GetCertificateInfo` → formatted details: subject/issuer, serial,
  version, validity window, signature algorithm, CA flag, current validity, key usage, SANs).
- **Load / Save PEM & DER** and **Import / Export PFX** (PKCS#12, password-protected; import reconstructs the
  `AsymmetricCipherKeyPair` from the certificate's public key + the recovered private key).
- **Create & Verify CSR** (PKCS#10) for the subject DN.
- **Issue certificate from CSR** — signs the CSR with the loaded certificate acting as CA (issuer name taken
  from the CA's `SubjectDN`, end-entity extensions: DigitalSignature | KeyEncipherment, CA=false).
- **Validate chain** — validates the issued certificate against the CA as trusted root.

The page follows the established page conventions (self-contained in-memory key/cert state like the PQC page,
`PageViewModelBase` busy/overlay/InfoBar flow, Carbon `SettingsCardExpander` + editors, compiled bindings with
`x:DataType`). RSA key generation runs off the UI thread (`Task.Run`) behind the indeterminate overlay.

Also added the minimal **Desktop application (GUI)** section to the root `README.md` (what the app is, how to
run it, and the page list) — the documentation deliverable for this phase.

## Files / modules touched

**Created**
- `src/Enigma.Cryptography.Desktop/ViewModels/X509PageViewModel.cs`
- `src/Enigma.Cryptography.Desktop/Views/X509PageView.axaml`
- `src/Enigma.Cryptography.Desktop/Views/X509PageView.axaml.cs`
- `docs/done/FEATURE-002-PHASE09.md`

**Modified**
- `src/Enigma.Cryptography.Desktop/ServiceCollectionExtensions.cs` — registered
  `IX509CertificateServiceFactory` (singleton) and the X.509 page (Transient) + view model (Singleton).
- `src/Enigma.Cryptography.Desktop/ViewModels/MainWindowViewModel.cs` — added the "X.509" navigation item
  (`Icon.certificate`).
- `README.md` — added the "Desktop application (GUI)" section.
- `docs/roadmap.md` — PHASE09 → DONE; FEATURE-002 item → DONE.
- `docs/plan/FEATURE-002.md` — PHASE09 status and header status → DONE.

## Design decisions (within the plan)

- **Self-contained page** with its own in-memory key material rather than the shared `RsaKeyStore`: the X.509
  flows need up to two independent key pairs (CA/issuer + request), so a shared single-RSA store would not
  fit. Mirrors the PQC page precedent.
- **Mini-PKI linear flow** (self-signed CA → CSR → issue leaf → validate against CA). This is exactly what the
  library's `ValidateChain` requires: a trust anchor must be a self-signed certificate with
  `BasicConstraints ≥ 0` (CA flag on). Defaults (CA=true, KeyCertSign on) make the full flow work out of the box.
- **Validity as "days"** (`notBefore = now − 1 day`, `notAfter = now + days`) via an `IntEditor`, instead of two
  date pickers — simpler and avoids clock-skew "not yet valid" surprises.
- **Issuer DN is derived from the CA certificate's `SubjectDN`** on issuance (it is not a free-form input — that
  is how X.509 issuance works). Noted in the UI copy.
- **SANs** built via `GeneralNames.GetInstance(new DerSequence(...))` to robustly support one-or-many DNS names.

## Build / test evidence

- `dotnet build Enigma.Cryptography.slnx` — **Build succeeded, 0 Warning(s), 0 Error(s)** (respecting
  `TreatWarningsAsErrors`; no `NU1605`). Compiled bindings are ON, so every `{Binding}` path on the new view
  was validated against `X509PageViewModel` at build time.
- `dotnet test src/UnitTests/UnitTests.csproj` — **Passed: 1344, Failed: 0, Skipped: 0**. (The runner needs
  `DOTNET_ROOT=$HOME/.dotnet` set in this WSL environment; unrelated to the change. The `MTP0001` message is a
  pre-existing test-tooling informational warning, not a build warning.)
- **Flow verification (headless):** a throwaway harness reproducing the ViewModel's exact library-call sequence
  passed every check — self-signed CA generation + inspect; PEM, DER and PFX round-trips; CSR generate + verify;
  issue-from-CSR (correct subject/issuer, end-entity); chain validation succeeds against the CA and is rejected
  against an unrelated CA.

## Deviations & follow-ups

- **GUI not launched interactively.** This WSL environment has no display, so the Avalonia app was not run
  interactively; the acceptance flows were verified via the clean compiled-bindings build (UI wiring) plus the
  headless harness above (crypto call sequence). A visual smoke-run on a machine with a display is recommended
  before release.
- **Line endings (recommendation only):** no CRLF↔LF churn was observed while touching these files; nothing to
  normalize as part of this phase.
- FEATURE-002 is now complete. The next roadmap item is **FEATURE-003** (CLI app), which will duplicate some
  crypto-wiring logic (accepted, per the plan's no-shared-layer decision).
