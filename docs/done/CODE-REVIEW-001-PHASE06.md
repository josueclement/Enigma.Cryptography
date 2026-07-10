# CODE-REVIEW-001 PHASE06 — [Medium] Signature-algorithm magic-string inconsistency

## Summary

The RSA signer-algorithm name was hard-coded as a magic string in ~8 places across the solution, cased
two inconsistent ways:

- `"SHA256withRSA"` (lower-case `with`) — the `PublicKey` factory, CLI `RsaCommand`, Desktop `RsaPageViewModel`.
- `"SHA256WithRSA"` (upper-case `With`) — the `X509` factory, CLI `CertCommand`, Desktop `X509PageViewModel`, tests.

BouncyCastle resolves both (its lookup is case-insensitive), so this was an internal-consistency /
maintainability defect, not a functional bug.

**Fix.** Introduced a single public constants class `Enigma.Cryptography.SignatureAlgorithms` with
`Sha1WithRsa` / `Sha256WithRsa` / `Sha384WithRsa` / `Sha512WithRsa`, whose values use the **canonical
JCA / BouncyCastle standard-algorithm-name casing** (lower-case `with`, e.g. `SHA256withRSA`). Every
signer-algorithm magic string in the library, CLI, Desktop, and the two X.509 tests now references these
constants. The X.509 side's former `WithRSA` casing is normalized to `withRSA` — functionally identical
(BouncyCastle is case-insensitive), which is why the plan tagged this `[behavioral]`.

## Files/modules touched

**Created (library)**
- `src/Enigma.Cryptography/SignatureAlgorithms.cs` — new `public static class` in the root namespace with
  the four RSA signature-algorithm constants + XML docs.

**Modified (library)**
- `src/Enigma.Cryptography/PublicKey/IPublicKeyServiceFactory.cs` — `CreateRsaService` /
  `CreateRsaOaepService` default param values now `= SignatureAlgorithms.Sha256WithRsa`; `<param>` docs
  point at `SignatureAlgorithms`.
- `src/Enigma.Cryptography/PublicKey/PublicKeyServiceFactory.cs` — same two default param values.
- `src/Enigma.Cryptography/X509/IX509CertificateServiceFactory.cs` — `CreateService` default param value +
  `<param>` doc (was upper-case `WithRSA`).
- `src/Enigma.Cryptography/X509/X509CertificateServiceFactory.cs` — `CreateService` default param value.

**Modified (CLI)**
- `src/Enigma.Cryptography.Cli/Commands/RsaCommand.cs` — `SignerAlgorithmFor` switch arms use the constants.
- `src/Enigma.Cryptography.Cli/Commands/CertCommand.cs` — `SignerAlgorithmFor` switch arms use the constants
  (was upper-case `WithRSA`).

**Modified (Desktop)**
- `src/Enigma.Cryptography.Desktop/ViewModels/RsaPageViewModel.cs` — `SignerAlgorithmOptions` array +
  `SignerAlgorithm` switch use the constants.
- `src/Enigma.Cryptography.Desktop/ViewModels/X509PageViewModel.cs` — `SignatureAlgorithmOptions` array +
  `SignatureAlgorithm` switch use the constants; doc-comment casing fixed to `SHA256withRSA`.

**Modified (tests)**
- `src/UnitTests/SignatureAlgorithmsTests.cs` (new) — guards the constants against typos/drift.
- `src/UnitTests/X509/CertificateInfoTests.cs`, `src/UnitTests/X509/ChainValidationTests.cs` — the two
  `Asn1SignatureFactory("SHA256WithRSA", …)` literals now use `SignatureAlgorithms.Sha256WithRsa`
  (+ `using Enigma.Cryptography;`).

**Modified (tracking)**
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status updates.

## Design decisions

- **Canonical casing = lower-case `with` (`SHA256withRSA`).** This is the JCA / BouncyCastle standard
  algorithm-name form and was already used by the `PublicKey` side; the `X509` side's `WithRSA` was the
  outlier. Chosen over upper-case so the canonical value matches the underlying provider's documented names.
- **Constants (`const string`) over an enum.** The public factory APIs already accept `string`; `const`
  values slot directly into the existing default-parameter values (a compile-time-constant requirement an
  enum would also meet, but only by changing the public signatures — out of scope for an "internal-only"
  consistency fix). Keeping `string` preserves the API surface; the constants just give it a single source
  of truth. Marked `public` because callers pass these strings to the factories, so exposing canonical
  names lets them avoid the same magic-string trap.
- **Home = root namespace `Enigma.Cryptography`.** The constant is shared by both the `PublicKey` and
  `X509` modules; placing it in the enclosing namespace makes it reachable from every
  `Enigma.Cryptography.*` sub-namespace (library, CLI, Desktop) via enclosing-namespace lookup, so no new
  `using` directives were needed anywhere under that root (only the `UnitTests.*` tests required
  `using Enigma.Cryptography;`).
- **Desktop combo-box order/defaults preserved.** Only the literal strings were swapped for constants; each
  page's option ordering and default selected index are unchanged (the displayed text now reads
  `…withRSA`).

## Deviations & follow-ups

- **Public default-parameter values changed casing** (`PublicKey` unchanged in value; `X509` `WithRSA` →
  `withRSA`). Default param values are compile-time-baked into callers, so already-compiled consumers keep
  their old literal and recompiled consumers pick up the new one — either way functionally identical under
  BouncyCastle's case-insensitive lookup. No runtime behavior change; a one-line release note is optional.
- **Tests updated beyond the finding's enumerated production sites** — the two X.509 test literals were
  included to honor the recommended fix's "reference it everywhere" and keep a single source of truth. Low
  risk; the constant is public.
- **Line endings (CRLF):** no issues observed in the touched files; no action taken.

## Build/test evidence

- **Build:** `dotnet build` → **Build succeeded, 0 Warning(s), 0 Error(s)** (full solution incl. CLI +
  Desktop under `TreatWarningsAsErrors`; core library builds both `netstandard2.0` and `net8.0`).
- **Tests:** `dotnet test` → **Passed! Failed: 0, Passed: 1381, Skipped: 0** (net10.0 → net8.0). 8 new
  test cases (2 theories × 4 constants):
  - `SignatureAlgorithms_KnownConstant_ResolvesViaBouncyCastle` — each constant resolves via
    `SignerUtilities.GetSigner` (which throws on an unrecognized name), guarding against a typo in the
    canonical strings.
  - `SignatureAlgorithms_KnownConstant_UsesCanonicalLowercaseWith` — each constant ends with `withRSA`,
    pinning the canonical casing against future drift.
  - The `MTP0001` line in the test output is a pre-existing VSTest-vs-Microsoft.Testing.Platform property
    notice, not a compiler warning.
