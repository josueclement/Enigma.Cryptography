# FEATURE-005 — v5.0.0 release preparation (completion)

## Summary

Finalized Enigma.Cryptography **v5.0.0**: bumped the package version, completed the release notes
with a breaking-changes/migration guide, and closed the README documentation gaps — leaving
`develop` ready to merge into `main`. Built **directly on `develop`, no sub-branch** (explicit user
instruction, overriding the house `feature/…` convention).

Version chosen: **5.0.0** (major) — confirmed breaking changes since 4.4.0 (Argon2 `int`→enum,
removed sync `StreamExtensions.WriteByte`/`ReadByte`, `EncodingExtensions` default now UTF-8,
factory-method renames, sealed classes, GCM MAC-size validation).

## Files/modules touched

- **Modified:** `src/Enigma.Cryptography/Enigma.Cryptography.csproj` — `<Version>` `4.4.0` → `5.0.0`;
  added `<PackageReleaseNotes>` (5.0.0 highlights + migration pointer). `<TargetFrameworks>` already
  contained `net10.0` (committed by the user between `/interview` and `/build`), so no TFM edit was
  needed there.
- **Modified:** `RELEASENOTES.md` — renamed the top `(unreleased)` section to
  `v5.0.0 Release Notes` and reorganized it into *New Features · Security Hardening ·
  Breaking Changes & Migration · Compatibility (net10.0 + BouncyCastle 2.6.2) · Version*. Moved the
  misfiled `EncodingExtensions` UTF-8 behavioral change out of the v4.4.0 section into the v5.0.0
  breaking-changes guide (see Deviations), restoring v4.4.0 to its accurate "No breaking changes"
  tagged state.
- **Modified:** `README.md` — refreshed the "What's new" callout (4.4 → 5.0, now flagging breaking
  changes); added ISO 10126 to the Features padding bullet; stated supported TFMs
  (`netstandard2.0`/`net8.0`/`net10.0`) + BouncyCastle 2.6.2 near Installation; added a
  **Stream extensions** section (typed read/write + LV/TLV containers, with a code sample) and a
  **Utilities** section (introducing `RandomUtils`, `PemUtils`, `X509Utils`).
- **Modified:** `CLAUDE.md` — TFM sentence now includes `net10.0`; Modules-table Padding row now
  lists ISO 10126 (documentation freshness sweep, user-approved).
- **Modified (necessary code fix, see Deviations):**
  `src/Enigma.Cryptography/PublicKey/IPublicKeyServiceFactory.cs` — removed the redundant `public`
  modifier from the `CreateRsaService` and `CreateRsaOaepService` interface members.
- **Modified:** `docs/roadmap.md`, `docs/plan/FEATURE-005.md` — status TODO → IN PROGRESS → DONE.

## Deviations & follow-ups

- **Two-line source change (out of the plan's "docs-only" scope) — user-approved.** Adding `net10.0`
  to the library's TFMs made the net10.0 Roslyn analyzer enforce `IDE0040` (redundant accessibility
  modifier) as a build error on the two `public` interface members in `IPublicKeyServiceFactory`
  (net8.0/netstandard2.0 did not flag them). With `TreatWarningsAsErrors` + `EnforceCodeStyleInBuild`
  the net10.0 build failed. Removing the redundant `public` fixes it, aligns those members with every
  other interface in the codebase (which omit it), and is **not** an API change (interface members
  remain public). Confirmed via `AskUserQuestion` before touching source.
- **Release-notes correction.** The `EncodingExtensions` UTF-8 default change was documented under
  **v4.4.0** ("Behavioral Changes") but is actually post-4.4.0 work: commit
  `637f342 fix(CODE-REVIEW-001): default EncodingExtensions to UTF-8 across TFMs (PHASE02)`, and at
  tag `4.4.0` the code still used `Encoding.Default` with no such release-note section. The v4.4.0
  section was therefore self-contradictory ("No breaking changes" vs. a "Potentially breaking"
  block). Moved the change into the v5.0.0 breaking-changes/migration guide and restored v4.4.0.
- **Follow-up (not done):** `git tag 5.0.0` and the merge of `develop` into `main` are the user's to
  perform after review, per the plan (out of scope here).
- **Environment note (not a code issue):** `dotnet test` needs `DOTNET_ROOT=/home/jo/.dotnet` exported
  for the test app host to locate the .NET 10 runtime; `dotnet build` does not.
- **Line endings (CRLF):** no line-ending inconsistency observed in the touched files; no action taken
  (recommendation-only per the dev-workflow).

## Build/test evidence

- **Build:** `dotnet build` → **Build succeeded. 0 Warning(s), 0 Error(s).** Compiled all three
  library TFMs (`netstandard2.0`, `net8.0`, `net10.0`) and all six projects (library, CLI, Desktop,
  and the three test projects).
- **Tests:** `DOTNET_ROOT=/home/jo/.dotnet dotnet test` → **1473 passed, 0 failed, 0 skipped**
  (UnitTests 1402, Enigma.Cryptography.Desktop.Tests 37, Enigma.Cryptography.Cli.Tests 34).
- **No new tests** were required (documentation + release-metadata release). Definition-of-Done
  criteria 1–2 are met by the clean build and the fully-green existing suite; the net10.0 build fix is
  covered by the existing RSA/PublicKey tests (all passing). The README's C# samples were verified
  against the current source (the two new samples use only confirmed public APIs).
