# CODE-REVIEW-001-PHASE02 — [High] `Encoding.Default` diverges across target frameworks (completion)

## Summary

Fixed the High-severity finding that `EncodingExtensions` defaulted to `Encoding.Default` for its
no-argument overloads. `Encoding.Default` resolves to **UTF-8 on .NET (net8.0)** but to the
**system ANSI code page on netstandard2.0/.NET Framework**, so `byte[].GetString()` and
`string.GetBytes()` produced different bytes/strings depending on the consuming runtime — a real
correctness/security trap in a crypto library.

Changed the fallback to `Encoding.UTF8`, which is stable across every target framework and already
matches the library's explicit `GetUtf8Bytes()` / `GetUtf8String()` helpers. Added dedicated unit
tests for `EncodingExtensions` (none existed) and documented the behavioral change and the
historical divergence in `RELEASENOTES.md`.

## Files/modules touched

- **Modified:** `src/Enigma.Cryptography/Extensions/EncodingExtensions.cs`
  — `DefaultEncoding` field now `Encoding.UTF8` (was `Encoding.Default`), with a comment explaining
  why; updated the two `<param name="encoding">` XML docs (`GetString`, `GetBytes`) from
  "If null, Encoding.Default will be used" to "If null, UTF-8 is used (consistent across target
  frameworks)".
- **Created:** `src/UnitTests/Extensions/EncodingExtensionsTests.cs`
  — 12 `[Fact]`s: no-arg default equals UTF-8 (euro sign distinguishes UTF-8's 3 bytes from a
  single ANSI byte), no-arg overloads match the explicit UTF-8 helpers, round-trip losslessness,
  explicit-encoding honored (ASCII), the UTF-8/ASCII helper round-trips, and Base64/Hex/Base32
  encode-decode round-trips through the extensions.
- **Modified:** `RELEASENOTES.md` — added a "Behavioral Changes" subsection under the
  in-development v4.4.0 heading documenting the UTF-8 default and its potentially-breaking impact
  on netstandard2.0/.NET Framework consumers.
- **Created:** `docs/done/CODE-REVIEW-001-PHASE02.md` (this record).
- **Modified:** `docs/roadmap.md` (PHASE02 → DONE), `docs/plan/CODE-REVIEW-001.md`
  (PHASE02 status → DONE). CODE-REVIEW-001 base item stays IN PROGRESS (PHASE03–12 remain).

## Deviations & follow-ups

- **No version bump; no new release-notes version section.** v4.4.0 is not yet tagged (latest tag
  is 4.3.0), so it is the in-development version; the note was added to the existing v4.4.0 section
  rather than opening a new one. This is consistent with PHASE01, which also did not bump the
  version. The user owns whether to bump before release.
- **netstandard2.0/net48 execution leg deliberately not added here.** The plan's recommended fix
  says "*Ideally* add a netstandard2.0/net48 execution leg (**or at minimum** document the change
  … in RELEASENOTES)". The minimum (RELEASENOTES + unit tests) is done. Standing up a second
  execution leg is a test-infrastructure change that PHASE10 explicitly owns
  ("netstandard2.0 runtime never executed … ties directly to PHASE02"); pulling it in here would
  breach scope. **Consequence to note:** on the current test runtimes (net10.0 → net8.0)
  `Encoding.Default` already equals UTF-8, so the new tests pass but cannot *distinguish* the fix
  from the old behavior — their regression value is only realized once PHASE10 adds the net48 leg,
  where a revert to `Encoding.Default` would fail `GetBytes_NoEncoding_UsesUtf8`.
- **Pre-existing `MTP0001` info-warning** still emitted by the test SDK during `dotnet test`
  (VSTest-specific properties ignored under Microsoft.Testing.Platform). Not a compiler warning,
  not introduced by this phase; it belongs to PHASE09/PHASE10. No action taken.
- **`dotnet test --filter` is ignored** under Microsoft.Testing.Platform (same MTP0001 cause), so
  the filtered run executed the full suite regardless — which is fine for the DoD.
- **Line endings (CRLF):** no line-ending churn observed in this dev's diff; nothing to report.

## Build/test evidence

- **Build:** `dotnet build` → **Build succeeded, 0 Warning(s), 0 Error(s)** across all projects
  (core library net8.0 + netstandard2.0, CLI, Desktop, UnitTests).
- **Tests:** `dotnet test` → **Passed! Failed: 0, Passed: 1356, Skipped: 0, Total: 1356**
  (UnitTests, net10.0) — 1344 prior + 12 new `EncodingExtensions` tests.
- **Acceptance criteria (from the plan's PHASE02 recommended fix):**
  - Default encoding is now `Encoding.UTF8`, consistent across TFMs — verified in
    `EncodingExtensions.cs`; the no-arg overloads no longer reference `Encoding.Default`.
  - Unit tests added for `EncodingExtensions` — `EncodingExtensionsTests.cs`, 12 facts, all green.
  - Change + historical divergence documented in `RELEASENOTES.md` (the "at minimum" path).
  - Default change treated as potentially breaking for netstandard2.0 consumers — called out in
    the release notes with the explicit-`Encoding` escape hatch.
