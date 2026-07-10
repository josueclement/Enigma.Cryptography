# Enigma.Cryptography — Roadmap

Single registry of all tracked work items. Details live in `docs/plan/<ID>.md`; completion
records in `docs/done/<ID>.md`.

| ID          | Title                                                  | Status | Plan                     |
|-------------|-------------------------------------------------------|--------|--------------------------|
| FEATURE-001 | TOTP support (HMAC, Base32, HOTP, TOTP, provisioning)  | DONE        | docs/plan/FEATURE-001.md |
| - PHASE01   | Base32 encoder                                         | DONE        | (in FEATURE-001.md)      |
| - PHASE02   | HMAC module                                            | DONE        | (in FEATURE-001.md)      |
| - PHASE03   | HOTP module                                            | DONE        | (in FEATURE-001.md)      |
| - PHASE04   | TOTP module + provisioning + docs/version             | DONE        | (in FEATURE-001.md)      |
| FEATURE-002 | Avalonia desktop app (all library functionality)      | DONE        | docs/plan/FEATURE-002.md |
| - PHASE01   | Scaffolding & shell (nav, DI, theme/config, logging)  | DONE        | (in FEATURE-002.md)      |
| - PHASE02   | Symmetric ciphers (Block + Stream) pages              | DONE        | (in FEATURE-002.md)      |
| - PHASE03   | Hashing & HMAC pages                                   | DONE        | (in FEATURE-002.md)      |
| - PHASE04   | KDF (PBKDF2 + Argon2) pages                            | DONE        | (in FEATURE-002.md)      |
| - PHASE05   | Encoding & utilities (Encoding/Random/Padding/Stream) | DONE        | (in FEATURE-002.md)      |
| - PHASE06   | OTP (HOTP/TOTP/provisioning) page                     | DONE        | (in FEATURE-002.md)      |
| - PHASE07   | Asymmetric — Keys & RSA pages                          | DONE        | (in FEATURE-002.md)      |
| - PHASE08   | PQC (ML-DSA + ML-KEM) pages                            | DONE        | (in FEATURE-002.md)      |
| - PHASE09   | X.509 certificates page                               | DONE        | (in FEATURE-002.md)      |
| FEATURE-003 | CLI app `enigma-crypto` (all library functionality)   | DONE        | docs/plan/FEATURE-003.md |
| - PHASE01   | Scaffolding (root command + I/O conventions)          | DONE        | (in FEATURE-003.md)      |
| - PHASE02   | Symmetric ciphers (block + stream) commands           | DONE        | (in FEATURE-003.md)      |
| - PHASE03   | Hashing & HMAC commands                                | DONE        | (in FEATURE-003.md)      |
| - PHASE04   | KDF (pbkdf2 + argon2) commands                         | DONE        | (in FEATURE-003.md)      |
| - PHASE05   | Encoding & utilities commands                          | DONE        | (in FEATURE-003.md)      |
| - PHASE06   | OTP commands                                           | DONE        | (in FEATURE-003.md)      |
| - PHASE07   | RSA commands                                           | DONE        | (in FEATURE-003.md)      |
| - PHASE08   | PQC commands                                           | DONE        | (in FEATURE-003.md)      |
| - PHASE09   | X.509 commands + full CLI README                      | DONE        | (in FEATURE-003.md)      |
| FEATURE-004 | Repository text/line-ending config (.gitattributes + .editorconfig) | DONE | docs/plan/FEATURE-004.md |
| CODE-REVIEW-001 | Full-solution code review (library + CLI + Desktop + tests/build/docs) | DONE | docs/plan/CODE-REVIEW-001.md |
| - PHASE01   | [High] Desktop off-UI-thread bound-state mutation      | DONE | (in CODE-REVIEW-001.md) |
| - PHASE02   | [High] Encoding.Default diverges across TFMs           | DONE | (in CODE-REVIEW-001.md) |
| - PHASE03   | [High] RSA PKCS#1 v1.5 only (no OAEP)                   | DONE | (in CODE-REVIEW-001.md) |
| - PHASE04   | [Medium] PBKDF2 hardwired to HMAC-SHA1                  | DONE | (in CODE-REVIEW-001.md) |
| - PHASE05   | [Medium] X.509 revocation off + swallowed exceptions   | DONE | (in CODE-REVIEW-001.md) |
| - PHASE06   | [Medium] Signer-algorithm magic-string casing          | DONE | (in CODE-REVIEW-001.md) |
| - PHASE07   | [Medium] Argument-validation gaps                      | DONE | (in CODE-REVIEW-001.md) |
| - PHASE08   | [Medium] Consistency & conventions                     | DONE | (in CODE-REVIEW-001.md) |
| - PHASE09   | [Medium] Build & process hygiene                       | DONE | (in CODE-REVIEW-001.md) |
| - PHASE10   | [Medium] Test coverage & quality                       | DONE | (in CODE-REVIEW-001.md) |
| - PHASE11   | [Low] App duplication (no shared layer)                | ABANDONED — deliberate "no shared layer" design tradeoff (CLI/Desktop dogfood the in-dev API independently, per CLAUDE.md); shared-helper extraction not worth the coupling. No replacement. | (in CODE-REVIEW-001.md) |
| - PHASE12   | [Low] Docs & metadata                                  | ABANDONED — docs/metadata polish deprioritized; the low-severity cleanups are not worth tracking as a review finding right now. No replacement. | (in CODE-REVIEW-001.md) |
| FEATURE-005 | v5.0.0 release preparation (versioning, release notes, README docs) | TODO | docs/plan/FEATURE-005.md |
