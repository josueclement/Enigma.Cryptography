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
| FEATURE-002 | Avalonia desktop app (all library functionality)      | IN PROGRESS | docs/plan/FEATURE-002.md |
| - PHASE01   | Scaffolding & shell (nav, DI, theme/config, logging)  | DONE        | (in FEATURE-002.md)      |
| - PHASE02   | Symmetric ciphers (Block + Stream) pages              | TODO        | (in FEATURE-002.md)      |
| - PHASE03   | Hashing & HMAC pages                                   | TODO        | (in FEATURE-002.md)      |
| - PHASE04   | KDF (PBKDF2 + Argon2) pages                            | TODO        | (in FEATURE-002.md)      |
| - PHASE05   | Encoding & utilities (Encoding/Random/Padding/Stream) | TODO        | (in FEATURE-002.md)      |
| - PHASE06   | OTP (HOTP/TOTP/provisioning) page                     | TODO        | (in FEATURE-002.md)      |
| - PHASE07   | Asymmetric — Keys & RSA pages                          | TODO        | (in FEATURE-002.md)      |
| - PHASE08   | PQC (ML-DSA + ML-KEM) pages                            | TODO        | (in FEATURE-002.md)      |
| - PHASE09   | X.509 certificates page                               | TODO        | (in FEATURE-002.md)      |
| FEATURE-003 | CLI app `enigma-crypto` (all library functionality)   | TODO        | docs/plan/FEATURE-003.md |
| - PHASE01   | Scaffolding (root command + I/O conventions)          | TODO        | (in FEATURE-003.md)      |
| - PHASE02   | Symmetric ciphers (block + stream) commands           | TODO        | (in FEATURE-003.md)      |
| - PHASE03   | Hashing & HMAC commands                                | TODO        | (in FEATURE-003.md)      |
| - PHASE04   | KDF (pbkdf2 + argon2) commands                         | TODO        | (in FEATURE-003.md)      |
| - PHASE05   | Encoding & utilities commands                          | TODO        | (in FEATURE-003.md)      |
| - PHASE06   | OTP commands                                           | TODO        | (in FEATURE-003.md)      |
| - PHASE07   | RSA commands                                           | TODO        | (in FEATURE-003.md)      |
| - PHASE08   | PQC commands                                           | TODO        | (in FEATURE-003.md)      |
| - PHASE09   | X.509 commands + full CLI README                      | TODO        | (in FEATURE-003.md)      |
