# FEATURE-003-PHASE09 — X.509 commands + full CLI README — DONE

## Summary

Added the `cert` command group to the `enigma-crypto` CLI, completing the tool's coverage of the library
(this is the final phase of FEATURE-003, which now flips to **DONE**). The group exposes the library's
`X509` module (`IX509CertificateService` + `X509Utils`) as a small end-to-end PKI workflow, mirroring the
Desktop app's X.509 page decisions (FEATURE-002 PHASE09):

- **`cert self-signed`** — generates an RSA key pair and a self-signed certificate. `--ca` defaults to
  **true** (so it doubles as a CA and can issue), `--key-usage` defaults to a sensible set based on `--ca`
  (CA: DigitalSignature+KeyCertSign+CrlSign; end-entity: DigitalSignature+KeyEncipherment). Cert written PEM
  (default, stdout or `--out`) or DER (`--format der`, requires `--out`); private key PEM to `--key-out`
  (optionally encrypted with `--key-password`). Optional PKCS#12 export via `--pfx`/`--pfx-password`
  (+`--pfx-alias`).
- **`cert csr`** — generates an RSA key pair and a PKCS#10 CSR (PEM), private key to `--key-out`.
- **`cert issue`** — signs a CSR with a CA cert + key: `--csr`, `--ca-cert` (PEM/DER, supplies issuer name +
  public key), `--ca-key` (+`--ca-key-password`). `--ca` defaults **false** (end-entity). The CA key pair is
  reconstructed as `new AsymmetricCipherKeyPair(caCert.GetPublicKey(), caPrivateKey)` and the issuer name is
  taken from `caCert.SubjectDN` (mirrors the Desktop issue flow).
- **`cert validate`** — validates a certificate's chain against one or more trusted CA certs (`--cert`,
  repeatable `--ca-cert`). A non-validating chain throws `InvalidCipherTextException` → **exit 1**.
- **`cert inspect`** — prints a human-readable summary (subject, issuer, serial, validity, signature algo,
  CA flag, key usage, SANs). Input from `--in` file / stdin (PEM or DER, auto-detected) or from a PFX via
  `--pfx`/`--pfx-password`.

Shared decisions mirrored from the Desktop page: subject DN parsed RFC 2253-style via `new X509Name(...)`;
validity back-dated one day for clock skew; signature algo `SHA{1,256,384,512}WithRSA` via `--algo`; SANs as
comma-separated DNS names. Keys/certs/CSRs round-trip via `PemUtils`/`X509Utils` and BouncyCastle's
`PemReader`/`PemWriter`. The RSA and X.509 factories are constructed directly (no DI), per the FEATURE-003
plan. **No library code changed.**

Also delivered the phase's **documentation** deliverable:
- A dedicated CLI reference at `src/Enigma.Cryptography.Cli/README.md` (~836 lines) documenting **every**
  command group (block, stream, hash, hmac, kdf, encode/decode, pad/unpad, container, rand, hotp/totp/otp,
  rsa, mldsa/mlkem, cert) with per-command option tables (sourced verbatim from `--help`), verified
  examples, I/O conventions, an exit-code table, per-RID `dotnet publish` commands, and security notes.
- A **Command-line application (CLI)** section in the repo root `README.md`, sibling to the Desktop-app
  section, linking to the full reference.

## Files / modules touched

**Created:**
- `src/Enigma.Cryptography.Cli/Commands/CertCommand.cs` — the `cert` group with `self-signed`/`csr`/
  `issue`/`validate`/`inspect` and their shared option factories + helpers (subject/validity/key-size/algo/
  key-usage/SAN parsing, PEM/DER cert output, PEM key output with the `ref Stream? stdout` file-or-stdout
  pattern from `RsaCommand`, PEM CSR read/write, PEM-or-DER cert auto-detection via a leading-byte check,
  CA key-pair reconstruction, and the Desktop-style inspection formatter).
- `src/Enigma.Cryptography.Cli/README.md` — the full CLI command reference (authored against the built
  binary's `--help`; all examples executed and verified).
- `docs/done/FEATURE-003-PHASE09.md` — this record.

**Modified:**
- `src/Enigma.Cryptography.Cli/CliApplication.cs` — `BuildRootCommand()` now adds `cert` (after `mlkem`);
  class doc updated to note the X.509 phase completes the command tree.
- `README.md` (root) — added the **Command-line application (CLI)** section (after the Desktop-app section).
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE09 → `IN PROGRESS` → `DONE`; FEATURE-003 item → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `cert self-signed\|csr\|issue\|validate\|inspect` + PEM/DER/PFX load/save/export | ✅ all five subcommands present; PEM + DER + PFX all exercised |
| self-signed → inspect flow works | ✅ self-signed CA generated; `inspect` prints full details (file, stdin, DER, and PFX inputs all work) |
| CSR → issue → validate flow works | ✅ CSR → issued leaf → `validate` prints "Valid…", exit 0 |
| Validation failure exits 1 | ✅ leaf validated against a different CA → `Cryptographic failure`, exit 1 |
| CLI README (option/exit-code tables, examples, publish commands) written | ✅ `src/Enigma.Cryptography.Cli/README.md`; root README CLI section added |
| Full build clean | ✅ `dotnet build Enigma.Cryptography.slnx` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Library suite green | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)` (all
  projects, including Desktop).
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell for the xUnit v3 apphost — the same environment
  quirk noted in earlier phases, not a project issue. The `MTP0001` line is a pre-existing test-tooling info
  message, not a compiler warning.)
- **Manual invocation** (built `enigma-crypto`) — all pass:
  - **self-signed → inspect:** CA generated (PEM cert + key); `inspect --in`, `inspect` via stdin, and
    `inspect --in <DER>` all print the expected details; `--format der` + inspect round-trips; DER-to-stdout
    is rejected (exit 2).
  - **csr → issue → validate:** leaf CSR issued by the CA; issued cert shows `CA certificate: no`,
    end-entity key usage, and the requested SANs; `validate` against the CA → "Valid…", exit 0; against a
    different CA → exit 1.
  - **PFX:** `self-signed --pfx …` exports a PKCS#12; `inspect --pfx` reads it back; wrong `--pfx-password`
    → error, exit 2.
  - **encrypted CA key:** `self-signed --key-password`, then `issue --ca-key-password` succeeds and
    validates (exit 0); wrong `--ca-key-password` → `Cryptographic failure: pad block corrupted`, exit 1.
  - **overrides / validation:** `--key-usage` custom flags, `--ca false`, `--algo sha512` all reflected in
    `inspect`; bad subject DN and unknown key-usage flag → clean error, exit 2.
  - **help:** root `--help` lists `cert`; `cert --help` lists the five subcommands.

## Deviations & follow-ups

- **`--ca` defaults to true on `self-signed`.** Chosen to mirror the Desktop X.509 page and to make the
  documented CA→issue→validate flow work out of the box (BouncyCastle chain validation requires the trust
  anchor to be a CA with KeyCertSign). Pass `--ca false` for a pure end-entity self-signed certificate. This
  is the plan's "narrowest reasonable interpretation" of the low-impact defaults it delegated.
- **CA key pair is reconstructed from `--ca-cert` + `--ca-key`.** `issue` builds the issuer key pair as
  `new AsymmetricCipherKeyPair(caCert.GetPublicKey(), caPrivateKey)` (matching the Desktop's PFX-import
  path), so the CA public key comes from the certificate rather than requiring a separate public-key file.
- **Wrong PFX password maps to exit 2, wrong PEM key password to exit 1.** BouncyCastle raises a generic
  MAC-invalid error for a bad PKCS#12 password (→ catch-all → exit 2), whereas a bad PEM key password fails
  the AES padding check as `InvalidCipherTextException` (→ exit 1). Both are "wrong credential", but the
  exception types differ; left as-is rather than special-casing the PFX message. Minor inconsistency, noted.
- **Certificate DER output requires `--out`.** Raw DER cannot be sensibly interleaved with a PEM key on
  stdout, so `--format der` without `--out` is rejected with a usage error (exit 2). PEM is the stdout
  default.
- **PEM output carries a UTF-8 BOM** for keys and certificates (via `PemUtils`/`X509Utils`, which write with
  BOM-emitting `Encoding.UTF8`); CSR PEM (written via a raw `PemWriter`) has no BOM. Both round-trip fine
  (readers detect the BOM). Pre-existing library behaviour, unchanged here — same note as PHASE07.
- **No automated app tests** (per the plan): the CLI is verified by a clean build + the manual invocations
  above; the library suite still passes. A future integration-test project for the CLI is a possible
  enhancement.
- **Cross-app duplication with the Desktop app** (no shared layer) is expected and accepted per the plan; a
  shared façade is a possible future refactor tracked separately.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI sources.
  No action taken (recommendation-only per the workflow).
