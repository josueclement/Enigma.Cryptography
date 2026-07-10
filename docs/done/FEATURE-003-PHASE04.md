# FEATURE-003-PHASE04 — KDF (pbkdf2 + argon2) commands — DONE

## Summary

Added the `kdf` subcommand group to the `enigma-crypto` CLI, with two operations for password-based
key derivation:

- **`kdf pbkdf2`** — PBKDF2 (HMAC-SHA1) with `--iterations` (default 600000, OWASP 2023).
- **`kdf argon2`** — Argon2 (memory-hard) with `--iterations` (time cost, default 10), `--parallelism`
  (default 4), `--memory-pow2` (power-of-two exponent, default 16 → 64 MiB), `--variant`
  (argon2d/argon2i/argon2id, default argon2id) and `--argon2-version` (1.0/1.3, default 1.3).

Both derive a fixed-length key (`--size`, default 32 bytes) from `--password` (UTF-8) and `--salt`
(supplied encoded via `--salt-encoding`, default hex), and emit the key as hex/Base64 text on stdout
(`--encoding`, default hex) or as raw bytes to an `--out` file. Defaults mirror the Desktop app's KDF
page. The library factories (`Pbkdf2ServiceFactory`, `Argon2ServiceFactory`) are constructed directly
(no DI), consistent with the earlier phases. No library code changed.

The I/O common to both operations was factored into a new `Commands/KdfIo.cs` — the KDF analogue of
PHASE02's `PayloadIo` / PHASE03's `DigestIo`. Unlike those, a KDF has **no streamed data payload**: its
inputs are the password, salt, and cost parameters and its output is the derived key, so `KdfIo` owns
`--password`/`--salt`/`--salt-encoding`/`--size`/`--out`/`--encoding` and runs a `KdfOperation` delegate
that returns the key bytes. Each subcommand adds only its function-specific cost options. As with the
digest path, stdout encoding is restricted to **hex/Base64** while `--out` writes raw bytes.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `KdfIo.cs` — the shared KDF I/O helper: builds/adds `--password/-p`, `--salt`, `--salt-encoding`
  (hex|base64|base32, default hex), `--size/-s` (default 32), `--out/-o`, `--encoding/-e`
  (hex|base64, default hex); `RunAsync` resolves password/salt/size, validates them (non-empty password,
  non-empty salt, size > 0 → usage errors), runs the `KdfOperation` on a background thread
  (`Task.Run`, cancellation best-effort — the BouncyCastle generators are not interruptible), and writes
  the key via `OutputWriter`. Salt is decoded with the PHASE01 `InputResolver.FromEncoded`.
- `KdfCommand.cs` — the `kdf` group with `pbkdf2` and `argon2` subcommands. Cost options live per
  subcommand (differing defaults/descriptions for `--iterations`); Argon2 variant/version tokens map to
  the BouncyCastle constants via `private static` switch helpers with defensive default arms
  (argon2d/i/id → 0/1/2; 1.0/1.3 → 0x10/0x13). For Argon2, the password is converted to UTF-8 bytes and
  cleared in a `finally` (the library docs make the caller responsible for the byte[]). Stateless
  factories held as `static readonly` singletons. Per-option positivity checks (`--iterations`,
  `--parallelism`, `--memory-pow2`) raise usage errors.

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `kdf` (between `hmac` and `rand`); doc comment
  updated.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE04 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `kdf pbkdf2` implemented | ✅ matches RFC 6070 PBKDF2-HMAC-SHA1 vectors (c=1/2/4096, dkLen=20) |
| `kdf argon2` implemented | ✅ produces keys; variant/version/parallelism/memory overrides all take effect |
| Stable derived key for fixed inputs | ✅ identical output across repeated invocations (both functions); hex/base64/base32 salt encodings yield the same key |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build src/Enigma.Cryptography.Cli` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in PHASE02/PHASE03, not a project issue.)
- **Manual invocation** (built `enigma-crypto.dll`):
  - PBKDF2 known vectors (password `password`, salt `73616c74` = "salt", dkLen 20): c=1 →
    `0c60c80f961f0e71f3a9b524af6012062fe037a6`, c=2 → `ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957`,
    c=4096 → `4b007901b765489abead49d926f721d065a429c1` — all match RFC 6070.
  - Determinism: repeated `pbkdf2` and `argon2` calls with fixed inputs produce byte-identical keys;
    the same salt supplied as hex vs base32 (`ONQWY5A=`) yields the same key.
  - `--size 16` → 16-byte key (32 hex chars); `--out <file>` writes the raw 32-byte key (`wc -c` = 32).
  - `--encoding base64` renders the key as Base64.
  - Argon2 `--variant argon2i --argon2-version 1.0 --memory-pow2 12 --parallelism 1 -i 3` produces a
    distinct key from the argon2id/1.3 default, confirming the cost options are wired through.
  - Exit codes: success → 0; missing required `--salt` → 2 (parse error); empty `--password` → 2;
    invalid hex salt → 2; `--size 0` → 2; `--iterations 0` → 2; invalid `--variant` → 2.

## Deviations & follow-ups

- **`--salt` is required (not auto-generated):** a KDF's output must be reproducible from known inputs, so
  the salt is a required, caller-supplied value (decoded via `--salt-encoding`), mirroring how keys/nonces
  are supplied in the cipher commands. Generating a random salt inside `kdf` would make the output
  non-reproducible and force emitting the salt too; use the `rand` command to mint a salt when needed.
- **Derived-key output restricted to hex/Base64:** same decision as PHASE03's `DigestIo` — `--encoding`
  offers hex/base64 (Desktop's key-output options), while `--out` writes raw bytes for any consumer.
  `--salt-encoding` keeps the full hex/base64/base32 set for the input salt.
- **Password on the command line:** `--password` is visible in process args / shell history (documented in
  the option help). A `--password-stdin` / interactive prompt remains the plan's noted future enhancement.
- **Cancellation is best-effort:** derivation runs on a background thread via `Task.Run(..., ct)`; Ctrl-C
  is honoured up to the point the synchronous BouncyCastle generator starts, which cannot be interrupted
  mid-derivation. With default parameters this completes well under a second.
- **Argon2 password bytes cleared:** the UTF-8 password buffer created for the Argon2 call is zeroed in a
  `finally` (the `IArgon2Service` contract makes the caller responsible). PBKDF2 takes a `string` and the
  library clears its own derived buffer.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI
  sources. No action taken (recommendation-only per the workflow).
