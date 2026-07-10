# CODE-REVIEW-001 PHASE05 — [Medium] X.509 revocation off + over-broad exception swallowing

## Summary

Two related X.509 robustness findings, fixed together (`[behavioral]`):

1. **Revocation off + undocumented.** `X509CertificateService.ValidateChain` hardwired
   `PkixParameters.IsRevocationEnabled = false` with no way to enable revocation and no note that a
   revoked-but-otherwise-valid certificate would pass. It now takes an optional trailing
   `IEnumerable<X509Crl>? crls = null`:
   - `crls` null/empty (default) → `IsRevocationEnabled = false`, byte-for-byte the previous behavior.
   - `crls` supplied → `IsRevocationEnabled = true` and the CRLs are added to the PKIX store
     (`AddStoreCrl`); every certificate in the path is checked and a revoked one fails validation.
   The no-revocation-by-default limitation (and that CRLs are never fetched from the network) is now
   documented in the `IX509CertificateService.ValidateChain` XML docs.

2. **Over-broad exception swallowing** in `X509Utils`. Two bare `catch {}` blocks were narrowed so only
   the expected parse/validity errors are swallowed and genuinely unexpected errors surface:
   - `IsCurrentlyValid` → `catch (… when ex is CertificateExpiredException or CertificateNotYetValidException)`.
   - `ExtractSubjectAlternativeNames` → `catch (… when ex is IOException or ArgumentException or InvalidOperationException)`.

**Adversarial verification changed the fix.** An initial narrowing of the SAN catch to only
`IOException`/`ArgumentException` was **incorrect**: BouncyCastle 2.6.2 surfaces a malformed SAN as
`System.InvalidOperationException` ("unexpected implicit constructed encoding"; `Asn1ParsingException`
derives from `InvalidOperationException`), and such a certificate *loads fine* (extension values are
opaque octets decoded lazily). The too-narrow catch would therefore have turned a previously-empty SAN
list into a thrown exception from the public `GetCertificateInfo` on realistic untrusted-cert input — a
regression. This was caught by a verification pass, reproduced with a dedicated test (which failed against
the narrow catch with the exact `InvalidOperationException`), then fixed by adding `InvalidOperationException`.

## Files/modules touched

**Modified (library)**
- `src/Enigma.Cryptography/X509/IX509CertificateService.cs` — added the `crls` parameter, its `<param>`
  doc, and a `<remarks>` block stating revocation is off by default and CRLs are not network-fetched.
- `src/Enigma.Cryptography/X509/X509CertificateService.cs` — `ValidateChain` accepts `crls`; enables
  revocation and adds the CRL store only when CRLs are supplied; existing narrow
  `catch (PkixCertPathValidatorException)` left intact.
- `src/Enigma.Cryptography/Utils/X509Utils.cs` — narrowed the two `catch {}` blocks; added
  `using Org.BouncyCastle.Security.Certificates;`.

**Modified (tests)**
- `src/UnitTests/X509/ChainValidationTests.cs` — 3 revocation tests + `IssueLeafFromRoot` / `CreateCrl` helpers.
- `src/UnitTests/X509/CertificateInfoTests.cs` — 1 malformed-SAN regression test.

**Modified (tracking)**
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status updates.

## Design decisions

- **CRL collection over a bare `bool` flag (user-chosen, Option B).** A `bool checkRevocation` would be
  hollow: BouncyCastle's validator cannot fetch CRLs itself, so enabling revocation with no CRL source
  makes every validation fail. Accepting the CRLs makes the feature real and testable. Documentation-only
  and bool-flag alternatives were presented and rejected.
- **Optional trailing parameter over a new overload** — mirrors the PHASE04 decision: single clean
  signature, source-compatible for all existing 2-arg callers (CLI `CertCommand`, Desktop
  `X509PageViewModel`, tests). Binary-breaking (see below).
- **SAN catch set `IOException | ArgumentException | InvalidOperationException`** — the empirically
  confirmed BouncyCastle ASN.1 parse-error family; still excludes genuinely unexpected errors
  (`NullReferenceException`, `OutOfMemoryException`, etc.), honoring the finding's intent.
- **Two-level chain for revocation tests** — leaf issued directly by the root CA, so one root-signed CRL
  covers the whole checked path (the root trust anchor is not revocation-checked). Roots already carry
  `KeyUsage.CrlSign`.

## Deviations & follow-ups

- **Binary compatibility:** adding the optional parameter changes the compiled signature
  (`ValidateChain(X509Certificate, IEnumerable<X509Certificate>)` → `…, IEnumerable<X509Crl>?`), so
  pre-compiled consumers must recompile (source-compatible, binary-breaking). Same trade-off the user
  accepted in PHASE04. Worth a minor-version note at release.
- **CLI/Desktop not wired to CRL input (scope):** the plan's contract is the library API. `enigma-crypto
  cert validate` and the Desktop X.509 page still call the 2-arg default (revocation off). Exposing CRL
  input there is a reasonable additive follow-up (own FEATURE), matching how PHASE03/04 deferred app wiring.
- **Version:** a public API changed (release-worthy); `<Version>` not bumped here (versioning owned separately).
- **Docs (freshness sweep, user-accepted):** `README.md` X.509 example gained a note that revocation is off
  by default and enabled by passing CRLs; `RELEASENOTES.md` (unreleased → Security Hardening) gained a
  CODE-REVIEW-001 entry for the new CRL/revocation API + narrowed catches. Both edits ride in this commit.
  (Full RELEASENOTES backfill/versioning remains PHASE12's scope.)
- **Line endings (CRLF):** no issues observed in the touched files; no action taken.

## Build/test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → **Build succeeded, 0 Warning(s), 0 Error(s)** (full
  solution, incl. CLI + Desktop under `TreatWarningsAsErrors`). Confirms `PkixParameters.AddStoreCrl` and
  `X509Crl` resolve in BouncyCastle 2.6.2.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → **Passed! Failed: 0, Passed: 1373, Skipped: 0**
  (net10.0 → net8.0). 4 new tests:
  - `ChainValidationTests.ValidateChain_RevokedLeaf_WithCrl_Fails` — CRL listing the leaf serial → `false`.
  - `ChainValidationTests.ValidateChain_UnrevokedLeaf_WithCrl_Succeeds` — same setup, empty CRL → `true`
    (proves revocation is engaged, not soft-passed; the two form a differential pair).
  - `ChainValidationTests.ValidateChain_RevokedLeaf_NoCrlSupplied_Succeeds` — pins the additive default
    (2-arg call does not check revocation).
  - `CertificateInfoTests.GetCertificateInfo_MalformedSan_ReturnsEmpty` — a loadable cert with a malformed
    SAN returns an empty list rather than throwing (regression guard for the narrowed catch; failed with
    `InvalidOperationException` before the fix).
  - Existing `GetCertificateInfo_Expired_IsNotValidNow` / `_NoSans_ReturnsEmpty` / `_SubjectAlternativeNames`
    continue to pass, confirming the narrowed catches preserve the expected-path behavior.
  - (`--filter` is ignored under Microsoft.Testing.Platform, so the run executed the whole suite; the
    `MTP0001` line is a pre-existing VSTest-vs-MTP property notice, not a compiler warning.)
