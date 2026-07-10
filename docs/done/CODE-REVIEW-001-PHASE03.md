# CODE-REVIEW-001 PHASE03 — [High] RSA encryption offers only PKCS#1 v1.5 (no OAEP)

## Summary

The `PublicKey` module exposed RSA encryption only through `Pkcs1Encoding` (PKCS#1 v1.5), which is
padding-oracle-prone. This phase adds an **additive** OAEP option — the modern recommendation — without
touching the existing PKCS#1 API.

- New public enum `RsaOaepHash { Sha1, Sha256, Sha384, Sha512 }` selects the OAEP digest (used for both
  the OAEP hash and the MGF1 mask-generation hash).
- New factory method `IPublicKeyServiceFactory.CreateRsaOaepService(RsaOaepHash oaepHash = Sha256,
  string signerAlgorithm = "SHA256withRSA")` builds a `PublicKeyService` wired with
  `OaepEncoding(new RsaEngine(), <digest>)`. The `signerAlgorithm` parameter mirrors the sibling
  `CreateRsaService` so Sign/Verify remain configurable.
- The existing `CreateRsaService` (PKCS#1 v1.5) is unchanged and remains available for compatibility.

## Files/modules touched

**Created**
- `src/Enigma.Cryptography/PublicKey/RsaOaepHash.cs` — the OAEP hash-selection enum.
- `src/UnitTests/PublicKey/RsaOaepTests.cs` — tests for the new OAEP service (uses an `IClassFixture`
  to share one RSA-2048 key pair across cases).

**Modified**
- `src/Enigma.Cryptography/PublicKey/IPublicKeyServiceFactory.cs` — added `CreateRsaOaepService` with
  XML docs; added a note on `CreateRsaService` pointing to the OAEP alternative.
- `src/Enigma.Cryptography/PublicKey/PublicKeyServiceFactory.cs` — implemented `CreateRsaOaepService`
  and a private `CreateDigest(RsaOaepHash)` map; added `using`s for `Org.BouncyCastle.Crypto`,
  `...Crypto.Digests`, and `System`.
- `docs/roadmap.md`, `docs/plan/CODE-REVIEW-001.md` — status updates.

## Design decisions

- **Enum over string for the OAEP hash** (agreed with the user). A curated, type-safe set avoids
  crypto footguns (no `"MD5"`/typo → runtime `SecurityUtilityException`) and aligns with the review's
  own direction (PHASE06 anti-magic-string, PHASE08 Argon2 raw-ints → enums). The `signerAlgorithm`
  stays a string to match the existing convention; enum-ifying it is deferred to PHASE06.
- **Single hash selector.** OAEP hash and MGF1 hash are set to the same digest via BouncyCastle's
  `OaepEncoding(cipher, hash)` 2-arg constructor (standard practice; empty label). No separate MGF1
  knob was exposed.

## Deviations & follow-ups

- **Enum naming (verification nit, discretionary):** the new type is `RsaOaepHash`, whereas the
  library's only other enum is `OtpHashAlgorithm` (a `…HashAlgorithm` suffix). Kept `RsaOaepHash`
  deliberately — it matches the BCL's own `RSAEncryptionPaddingMode` (no `Algorithm` suffix) and reads
  cleanly. Because it is public, this is a "now or never" choice; flagged for the user before commit.
- **CLI/Desktop not wired to OAEP (scope):** the plan's contract is the library factory method only;
  the `enigma-crypto` `rsa` command and the Desktop RSA page still use PKCS#1 (`CreateRsaService`).
  Exposing OAEP there is a reasonable additive follow-up (own FEATURE), out of scope for this phase.
- **Version/RELEASENOTES:** adding a public API is release-worthy; `RELEASENOTES.md`/`<Version>` were
  not bumped here (release/versioning is owned separately; PHASE12 covers RELEASENOTES). Raised in the
  documentation freshness sweep.
- **Line endings (CRLF):** no issues observed in the touched files; no action taken.

## Build/test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → **Build succeeded, 0 Warning(s), 0 Error(s)**
  (full solution, incl. CLI + Desktop which use `TreatWarningsAsErrors`).
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → **Passed! Failed: 0, Passed: 1364,
  Skipped: 0** (net10.0 → net8.0). 8 of these are the new OAEP tests:
  - `CreateRsaOaepService_Default_RoundTrips`
  - `CreateRsaOaepService_AllHashes_RoundTrip` (Theory ×4: Sha1/Sha256/Sha384/Sha512)
  - `CreateRsaOaepService_DefaultHash_IsSha256` (pins the SHA-256 default — added per verification)
  - `CreateRsaOaepService_DecryptWithMismatchedHash_Throws`
  - `CreateRsaOaepService_SignVerify_RoundTrips`
  - (The `MTP0001` line on the test run is a pre-existing VSTest-vs-Microsoft.Testing.Platform property
    notice, not a compiler warning.)
- **Adversarial verification:** a 13-agent review workflow (4 lenses → per-finding refutation) found no
  correctness/security defects and no regressions; it surfaced the two items noted above (one acted on:
  the default-pinning test; one discretionary: the enum name).
