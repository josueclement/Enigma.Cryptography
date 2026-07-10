# FEATURE-005 — v5.0.0 release preparation (versioning, release notes, README docs)

**Status:** DONE · Single-phase · Build **directly on `develop`, no branch** (explicit user
instruction — overrides the house `feature/…` branch convention)

## Objective

Finalize Enigma.Cryptography **v5.0.0**: bump the version + packaging metadata, complete the
release notes with a breaking-changes/migration guide, and close the README documentation gaps —
leaving `develop` clean to merge into `main`. Documentation & release-metadata only; no public-API
code changes.

## Context

`develop` is 39 commits ahead of the last release tag (`4.4.0`) and carries four completed items —
FEATURE-002 (Avalonia desktop app), FEATURE-003 (`enigma-crypto` CLI), FEATURE-004 (repo text
normalization), and CODE-REVIEW-001 (full-solution review, the source of most library API changes).
The package version has **not** been bumped (csproj still reads `4.4.0`, an already-released tag),
`RELEASENOTES.md` has an incomplete top "(unreleased)" section, and the README has several gaps.

The changes since 4.4.0 include **breaking** ones, so per the "breaking → major" rule this release
is **5.0.0**. The working tree also has an (approved) uncommitted change adding `net10.0` to the
library's target frameworks.

## Scope

**In scope**

1. **`src/Enigma.Cryptography/Enigma.Cryptography.csproj`**
   - `<Version>` `4.4.0` → `5.0.0`.
   - Commit the staged `<TargetFrameworks>` = `netstandard2.0;net8.0;net10.0`.
   - Add a concise `<PackageReleaseNotes>` (5.0.0 highlights or a pointer to `RELEASENOTES.md`).

2. **`RELEASENOTES.md`** — turn the top `# Enigma.Cryptography (unreleased)` section into
   `# Enigma.Cryptography v5.0.0 Release Notes`, containing:
   - **Breaking Changes / Migration guide** — one entry + one-line migration per break:
     - Argon2 `int` variant/version → `Argon2Variant`/`Argon2Version` enums.
     - Removed `StreamExtensions.WriteByte(byte)`/`ReadByte()` → use `WriteByteAsync`/`ReadByteAsync`
       or `Stream`'s own instance methods.
     - `EncodingExtensions` default `Encoding.Default` → UTF-8 (behavior change on
       netstandard2.0/.NET Framework — pass an explicit encoding for ANSI).
     - New interface members `IPublicKeyServiceFactory.CreateRsaOaepService` and
       `IX509CertificateService.ValidateChain(…, IEnumerable<X509Crl>? crls = null)` — external
       implementers must add them.
     - `IBlockCipherParametersFactory.CreateGcmParameters` now throws `ArgumentException` on invalid
       `macSize` (must satisfy `GcmMacSize`: multiple of 8, 32–128).
     - Broader argument validation (CODE-REVIEW-001 PHASE07) may surface new
       `ArgumentException`/`ArgumentNullException`.
     - Reconcile with the breaks already listed in the current "unreleased" text (factory naming,
       Argon2 enum) so nothing is duplicated or contradicted.
   - **net10.0 TFM note** — record the addition and reconcile against the v4.4.0 "target frameworks
     unchanged — netstandard2.0 and net8.0" line so the history is consistent.
   - **New Features (additive)** — RSA-OAEP (`CreateRsaOaepService`, `RsaOaepHash`), selectable
     PBKDF2 PRF (`Pbkdf2Prf`), X.509 CRL revocation in `ValidateChain`, `CryptoDefaults`,
     `SignatureAlgorithms`, `GcmMacSize`, `EncodingServiceFactory`/`IEncodingServiceFactory`,
     sealed-class hardening.

3. **`README.md`** — four gap fixes:
   - New **StreamExtensions** subsection under Extensions: typed read/write + length-value (LV) /
     tag-length-value (TLV) containers, with a code sample. Source of truth:
     `src/Enigma.Cryptography/Extensions/StreamExtensions.*.cs`.
   - New short **Utilities** section introducing `RandomUtils.GenerateRandomBytes` (and noting
     `PemUtils`/`X509Utils`, currently only referenced indirectly).
   - Near **Installation**: state supported TFMs (`netstandard2.0`, `net8.0`, `net10.0`) and
     "built on BouncyCastle.Cryptography 2.6.2".
   - Add **ISO 10126** to the Features padding bullet (≈ line 25) to match the Padding table/API
     (`CreateIso10126Service()`); update the "What's new in **4.4**" callout (≈ line 12) to **5.0**.
   - Re-confirm the 20 existing C# samples still compile (already verified against source — no
     rewrites expected).

4. **`CLAUDE.md`** — update the target-frameworks sentence to include **net10.0** for the library
   (currently "targets `netstandard2.0` and `net8.0`; tests run on `net10.0`").

**Out of scope**
- Any code / public-API change (docs + release metadata only, apart from the csproj
  version/TFM/`<PackageReleaseNotes>` edits).
- A Desktop README, and any "Applications" (Desktop/CLI) entry in the release notes — both
  explicitly deselected by the user; defer to a future item if wanted.
- Git tag creation and the merge into `main` — the user performs these after the branch is clean.
- CRLF/line-ending normalization — recommendation-only per `dev-workflow` if observed.

## Design

- **Version single source of truth** is the csproj `<Version>` literal (not `Directory.Build.props`).
- **README is packed into the NuGet package** (`<PackageReadmeFile>README.md`), so README edits are
  shipped artifacts — keep them accurate.
- **`<PackageReleaseNotes>`** should be short (a highlights blurb and/or a pointer to
  `RELEASENOTES.md`), consistent with the library's existing minimal packaging metadata.
- **Release-notes structure** follows the existing file: reverse-chronological, one `#` H1 per
  version, `##` subsections (`New Features`, `Breaking Changes`, `Compatibility`, `Version`, …).
  The new v5.0.0 section sits at the top, above the existing v4.4.0 section.

## Acceptance criteria

- csproj: `<Version>` = `5.0.0`; `<TargetFrameworks>` includes `net10.0`; `<PackageReleaseNotes>`
  present and well-formed.
- `RELEASENOTES.md`: a finalized **v5.0.0** section with the breaking-changes/migration guide, the
  net10.0 note, and the full new-features list; no lingering "(unreleased)" heading.
- `README.md`: all four gap fixes applied; every C# sample still valid.
- `CLAUDE.md`: TFM sentence mentions net10.0.
- **`dotnet build`** succeeds with **zero warnings** (`TreatWarningsAsErrors` +
  `EnforceCodeStyleInBuild`); **`dotnet test`** fully green.
- Roadmap + this plan's status updated; completion doc `docs/done/FEATURE-005.md` written recording
  the version chosen, the breaking changes documented, the doc edits made, and build/test evidence.

## Notes

- Build runs on **`develop` directly** — no `feature/…` branch (user instruction overriding the
  house convention). The build flow's first change is flipping this item to `IN PROGRESS`.
- No new tests are required (documentation/metadata release); Definition-of-Done criteria 1–2 are
  met by a clean build + green existing suite, criteria 3–5 apply normally.
