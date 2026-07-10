# FEATURE-003 — CLI app `enigma-crypto` (all library functionality)

**Status: IN PROGRESS** · Multi-phase (9) · Build after FEATURE-002 · New end-user app, no library changes

## Context

Companion to **FEATURE-002** (the Avalonia desktop app): a cross-platform **command-line tool** —
`src/Enigma.Cryptography.Cli`, AssemblyName **`enigma-crypto`** — that exposes **every** library module as
a scriptable subcommand, modelled on `Enigma.Cryptography.DataEncryption.Cli`
(`System.CommandLine` 2.0.9, subcommands with validated options, exit codes). Like the Desktop app it calls
the library factories **directly** (no shared layer), so it doubles as a direct-usage reference. Build order
is Desktop first, so the CLI can mirror the per-module option/validation decisions settled there.

## Confirmed decisions (from the requirements interview)

- **Same repo, new project**: `src/Enigma.Cryptography.Cli` (AssemblyName `enigma-crypto`) added to
  `Enigma.Cryptography.slnx`, referencing the library via **`ProjectReference`**.
- **No shared layer**: the CLI composes the library factories directly (duplicating wiring with the Desktop
  app — accepted showcase trade-off).
- **CLI name `enigma-crypto`**: root command `enigma-crypto` with per-module subcommands.
- **I/O = files + inline values + stdin/stdout**: commands accept `--in`/`--out` file paths, inline
  `--value`/`--text` args for small data, **and** piping via stdin/stdout; progress/diagnostics to
  **stderr**; results to stdout; proper **exit codes**. Binary output to stdout is encoded (hex/Base64,
  selectable); `--out` writes raw bytes.
- **All modules in scope**, including a developer-oriented `container` command (Extensions: build/inspect
  length-value & tag-length-value blobs), plus `rand`, `pad`/`unpad`.
- **No new automated app tests**: verification is a clean build + manual invocation of each subcommand
  (file, inline, and piped forms) checking outputs + exit codes. The library test suite must still pass.
- **Documentation**: the CLI gets **thorough** docs — a dedicated README/command reference (option +
  exit-code tables, examples, self-contained publish commands) — finalized in PHASE09, plus a root-README
  CLI section.

## House conventions applied (no need to ask)

- **dotnet-solution-setup**: `net10.0`, `OutputType Exe`, `AssemblyName enigma-crypto`, `RootNamespace`
  set; `LangVersion 14`, `Nullable enable`, `ImplicitUsings disable`, `TreatWarningsAsErrors true`;
  `IsPackable=false`; `.slnx` format.
- **System.CommandLine 2.0.9** (reference's version/API): `SetAction((parseResult, ct) => …)`; constrain
  option values with `AcceptOnlyFromAmong(...)`; token→enum mapping via `private static` switch helpers with
  defensive default arms; conditional cross-option requirements validated by hand (System.CommandLine can't
  express "required if another option has value X").
- **Minimal/no DI**: since there's no shared layer, construct the library factories directly in the command
  handlers (a light `Host.CreateApplicationBuilder` for DI is optional and only if it earns its keep).
- **dotnet-async**: async command handlers; thread `CancellationToken` (Ctrl-C) into streaming ops; report
  progress to stderr for long file operations.
- **dev-workflow**: one branch per phase from current `HEAD`, per-phase `docs/done/FEATURE-003-PHASENN.md`,
  progress table + commit message per phase, Definition of Done.

## Defaults applied (low-impact)

- **Exit codes** (mirror reference's `ExitCodes`): `0` success; `1` cryptographic failure (wrong
  credential / tampered ciphertext / verify-false, mapped from `InvalidCipherTextException` &c.); `2` usage /
  I/O / other errors. `OperationCanceledException` maps to a distinct cancel code (or `130`).
- **Output encoding**: default hex for digests/MACs; Base64/hex selectable for binary payloads; raw bytes
  only when `--out <file>` is given.
- **TOTP provisioning = otpauth URI text build/parse only, no QR**.
- Passwords via `--password` (documented caveat: visible in process args/history; a `--password-stdin` /
  prompt option is a possible enhancement, noted not required).
- Keys/certs read & written as PEM/DER/PFX via `PemUtils`/`X509Utils`.

## Command tree (subcommands mirror the Desktop module groups)

- `block encrypt|decrypt` — algorithm × mode × padding, `--key`/`--iv`/`--nonce`, GCM `--mac-size`/`--aad`.
- `stream encrypt|decrypt` — `chacha20`/`chacha20-rfc7539`/`salsa20`, `--key`/`--nonce`.
- `hash` — `--algo md5|sha1|sha256|sha512|sha3` (+ `--bits` for SHA-3).
- `hmac` — `--algo sha1|sha256|sha512`, `--key`.
- `kdf pbkdf2|argon2` — size/salt/iterations (+ Argon2 parallelism/memory/variant/version).
- `encode`/`decode` — `base64|hex|base32`.
- `rand` — `--size`, output encoding.
- `pad`/`unpad` — scheme + `--block-size`.
- `container build|inspect` — length-value / tag-length-value framing (Extensions).
- `hotp`, `totp` (generate/verify/remaining), `otp secret|uri|parse`.
- `rsa keygen|encrypt|decrypt|sign|verify` (+ PEM key I/O, `--key-password`).
- `mldsa keygen|sign|verify`, `mlkem keygen|encapsulate|decapsulate`.
- `cert self-signed|csr|issue|validate|inspect` (+ PEM/DER/PFX load/save/export).

## Phase breakdown

Each module phase adds its subcommand(s) to the root command, reusing the shared I/O + validation helpers
from PHASE01, and calling the library factories directly.

### PHASE01 — Scaffolding & I/O conventions — Status: DONE
- **New project** `src/Enigma.Cryptography.Cli/…csproj` (conventions above, `System.CommandLine` 2.0.9,
  `ProjectReference` → library); add to `Enigma.Cryptography.slnx`.
- `Program.cs` (build root command, parse, invoke), `CliApplication.cs` (`BuildRootCommand()`), `ExitCodes`.
- **Shared I/O layer**: helpers to read input from `--in` file / `--value`/`--text` inline / stdin (in
  precedence order) and write to `--out` file / stdout (with output-encoding selection); a
  `--progress`→stderr reporter; conditional-requirement validation helpers; consistent error→stderr +
  exit-code mapping.
- **Acceptance**: `enigma-crypto --help` / `--version` work; solution builds zero-warning; existing library
  tests pass. (No crypto subcommands yet, or a trivial `rand` smoke.)

### PHASE02 — Symmetric ciphers — Status: DONE
- `block encrypt|decrypt` and `stream encrypt|decrypt` with file/inline/stdin I/O + Ctrl-C cancel.
- **Acceptance**: `echo`/file round-trips per algorithm; GCM tamper → exit 1; build clean.

### PHASE03 — Hashing & HMAC — Status: TODO
- `hash` and `hmac` (file/inline/stdin), hex/Base64 output.
- **Acceptance**: known-vector spot check (e.g. `echo -n abc | enigma-crypto hash --algo sha256`); clean.

### PHASE04 — KDF — Status: TODO
- `kdf pbkdf2` and `kdf argon2`.
- **Acceptance**: stable derived key for fixed inputs; clean.

### PHASE05 — Encoding & utilities — Status: TODO
- `encode`/`decode` (base64/hex/base32), `rand`, `pad`/`unpad`, `container build|inspect`.
- **Acceptance**: `echo -n hi | enigma-crypto encode base64` and decode round-trip; pad↔unpad; clean.

### PHASE06 — OTP — Status: TODO
- `hotp`, `totp` (generate/verify/remaining), `otp secret|uri|parse`.
- **Acceptance**: RFC spot-check; URI build↔parse round-trip; clean.

### PHASE07 — RSA — Status: TODO
- `rsa keygen|encrypt|decrypt|sign|verify` with PEM key I/O (`--key-password`).
- **Acceptance**: keygen→encrypt→decrypt and sign→verify round-trips (verify-fail → exit 1); clean.

### PHASE08 — PQC — Status: TODO
- `mldsa keygen|sign|verify`, `mlkem keygen|encapsulate|decapsulate` (levels 44/65/87, 512/768/1024).
- **Acceptance**: sign→verify and encapsulate→decapsulate round-trips per level; clean.

### PHASE09 — X.509 + full CLI README — Status: TODO
- `cert self-signed|csr|issue|validate|inspect` + PEM/DER/PFX load/save/export.
- **Docs**: write the dedicated CLI README (command/option/exit-code tables, examples, per-RID
  `dotnet publish -r <RID> --self-contained` commands) + a CLI section in the repo root `README.md`.
- **Acceptance**: self-signed→inspect and CSR→issue→validate flows work; full build clean; library suite
  green; item flips to DONE.

## Suggested branches (created later by `/build`, from current HEAD)
- `feature/feature-003-phase01-cli-scaffolding`
- `feature/feature-003-phase02-symmetric`
- `feature/feature-003-phase03-hashing`
- `feature/feature-003-phase04-kdf`
- `feature/feature-003-phase05-encoding-utils`
- `feature/feature-003-phase06-otp`
- `feature/feature-003-phase07-rsa`
- `feature/feature-003-phase08-pqc`
- `feature/feature-003-phase09-x509`

## Verification (per phase — in lieu of automated app tests)
1. `dotnet build` — **zero warnings** (`TreatWarningsAsErrors`).
2. Existing library suite still passes (`dotnet run --project src/UnitTests` / `dotnet test`).
3. **Manual invocation** of each new subcommand in its file, inline (`--value`/`--text`), and piped
   (stdin/stdout) forms; assert outputs + exit codes; round-trips where applicable.
4. Roadmap + this plan's phase status updated; `docs/done/FEATURE-003-PHASENN.md` written.

## Notes / follow-ups
- `--password` on the command line is visible in process listings/shell history — a `--password-stdin` or
  interactive prompt is a sensible **future** enhancement (not required here).
- Cross-app duplication with FEATURE-002 is expected (no shared layer); a shared library is a possible
  future refactor, tracked separately.
- **Line endings (recommendation only):** if a build surfaces CRLF↔LF churn, note it in that phase's
  completion doc; do not normalize as part of this feature.
