# CODE-REVIEW-001 PHASE04 — [Medium] PBKDF2 hardwired to HMAC-SHA1 PRF

## Summary

`Pbkdf2Service` built its `Pkcs5S2ParametersGenerator` with no digest argument, so the PRF was fixed to
HMAC-SHA-1 with no way to select a stronger digest. This phase adds an **additive** PRF selector — the
modern recommendation is HMAC-SHA-256+ — while keeping HMAC-SHA-1 as the default so existing behavior
and test vectors are unchanged.

- New public enum `Pbkdf2Prf { HmacSha1, HmacSha256, HmacSha384, HmacSha512 }` (same digest set as the
  PHASE03 `RsaOaepHash`). Members carry the `Hmac` prefix because PBKDF2's PRF is an HMAC over the digest
  (RFC 8018 / "PBKDF2-HMAC-SHA256").
- `IPbkdf2Service.GenerateKey` gains a trailing optional parameter `Pbkdf2Prf prf = Pbkdf2Prf.HmacSha1`.
- `Pbkdf2Service` now builds `new Pkcs5S2ParametersGenerator(CreateDigest(prf))` and maps the enum to a
  BouncyCastle `IDigest` via a private `CreateDigest` switch (mirrors `PublicKeyServiceFactory.CreateDigest`).

## Files/modules touched

**Created**
- `src/Enigma.Cryptography/KDF/Pbkdf2Prf.cs` — the PRF-selection enum.

**Modified**
- `src/Enigma.Cryptography/KDF/IPbkdf2Service.cs` — added the optional `prf` parameter + XML doc.
- `src/Enigma.Cryptography/KDF/Pbkdf2Service.cs` — wired the PRF-selecting generator, added the
  `CreateDigest(Pbkdf2Prf)` map and the `Org.BouncyCastle.Crypto` / `...Crypto.Digests` usings, and
  refreshed the class remarks.
- `src/UnitTests/KDF/Pbkdf2ServiceTests.cs` — added PRF tests (see below).
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status updates.

## Design decisions

- **Optional parameter over a new overload** (chosen by the user). Single, cleanest method signature;
  source-compatible for every existing call site (all pass ≤ 4 args). The alternative — a separate
  overload leaving the 4-arg method untouched — was rejected in favor of the simpler API.
- **Enum over string for the PRF** (matches the PHASE03 decision and the PHASE06/08 anti-magic-string
  direction). Curated, type-safe, no runtime `SecurityUtilityException` on a typo.
- **HMAC-SHA-1 kept as the default** — additive, not behavioral. Preserves the existing `pbkdf2.csv`
  known-answer vectors and every current caller's output.

## Deviations & follow-ups

- **Binary compatibility (user-accepted):** adding an optional parameter changes the compiled method
  signature (`GenerateKey(int,string,byte[],int)` → `...,Pbkdf2Prf`), so pre-compiled consumers must
  recompile (source-compatible, binary-breaking). The user chose this shape deliberately over the
  binary-compatible overload approach. Worth a minor-version note at release.
- **CLI/Desktop not wired to the PRF selector (scope):** the plan's contract is the library API only;
  the `enigma-crypto` `kdf pbkdf2` command and the Desktop KDF page still call the 4-arg `GenerateKey`
  (default HMAC-SHA-1). Exposing the PRF there is a reasonable additive follow-up (own FEATURE), matching
  how PHASE03 deferred CLI/Desktop OAEP wiring.
- **Version/RELEASENOTES:** adding a public API is release-worthy; `RELEASENOTES.md`/`<Version>` were not
  bumped here (release/versioning owned separately; PHASE12 covers RELEASENOTES). Raised in the freshness
  sweep.
- **Line endings (CRLF):** no issues observed in the touched files; no action taken.

## Build/test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → **Build succeeded, 0 Warning(s), 0 Error(s)**
  (full solution, incl. CLI + Desktop which use `TreatWarningsAsErrors`). The clean build also confirms
  the `Pkcs5S2ParametersGenerator(IDigest)` constructor exists in BouncyCastle 2.6.2.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → **Passed! Failed: 0, Passed: 1369,
  Skipped: 0** (net10.0 → net8.0). 5 of these are new PBKDF2 tests:
  - `GenerateKey_HmacSha256_MatchesKnownVectors` (Theory ×3: c=1 / c=2 / c=4096 canonical
    PBKDF2-HMAC-SHA256 vectors, password="password", salt="salt", dkLen=32) — proves correctness against
    an external reference, not just internal consistency.
  - `GenerateKey_DefaultPrf_EqualsExplicitHmacSha1` — pins the additive default (default == HMAC-SHA-1).
  - `GenerateKey_DifferentPrfs_ProduceDifferentKeys` — all four PRFs are wired to distinct digests.
  - (The `MTP0001` line on the test run is a pre-existing VSTest-vs-Microsoft.Testing.Platform property
    notice, not a compiler warning. Note: `--filter` is ignored under Microsoft.Testing.Platform, so the
    run above executed the entire suite.)
