# FEATURE-003-PHASE06 — OTP commands — DONE

## Summary

Added the one-time-password commands to the `enigma-crypto` CLI, exposing the library's `Otp` module
(HOTP/TOTP generation & verification plus `otpauth://` provisioning):

- **`hotp generate|verify`** — RFC 4226 counter-based codes. `generate` emits the code for a given
  `--counter`; `verify` checks a `--code` against `--counter` with an optional forward look-ahead
  `--window` (default 0), printing the matched counter on success and exiting `1` on a non-match.
- **`totp generate|verify|remaining`** — RFC 6238 time-based codes derived from the current UTC time.
  `generate` emits the current code; `verify` checks a `--code` within a symmetric drift `--window`
  (default 1), exiting `1` on a non-match; `remaining` reports the seconds left in the current
  `--period` step.
- **`otp secret|uri|parse`** — provisioning helpers. `secret` generates a random secret
  (`--size` ≥ 16, default 20; encoded output, default base32); `uri` builds an `otpauth://totp/`
  provisioning URI from a secret + account metadata; `parse` reads a URI (from `--uri` or stdin) and
  prints its fields, displaying the decoded secret in a selectable encoding (default base32).

The shared secret is supplied encoded via `--secret` + `--secret-encoding` (hex/base64/**base32**,
default base32 — the authenticator-app convention), mirroring the HMAC command's `--key`/`--key-encoding`
idiom and the Desktop app's OTP page (FEATURE-002 PHASE06). Common HOTP/TOTP options (secret, digits,
algorithm) and the decode/validate/map helpers live in a shared `OtpOptions` helper. The library factory
chains (HMAC → HOTP, HMAC → HOTP → TOTP) are constructed directly (no DI) and `OtpProvisioning` is used
statically, consistent with the earlier phases. **No library code changed.**

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `OtpOptions.cs` — `internal static` shared helper for the OTP group: factory methods for the options
  common to HOTP/TOTP (`--secret`, `--secret-encoding` default base32, `--digits` default 6, `--algo`
  default sha1 via `AcceptOnlyFromAmong`), plus `DecodeSecret` (rejects empty), `ValidateDigits` (4–9),
  and `MapAlgorithm`/`AlgorithmToken` token↔enum switches with defensive default arms. Options are
  returned per-call (each command reads from its own instances).
- `HotpCommand.cs` — the `hotp` group with `generate`/`verify`. Constructs `HotpServiceFactory(new
  HmacServiceFactory())`. `verify` throws `InvalidCipherTextException` on a non-match so the shared
  `CommandExecution` maps it to exit `1`; `--counter` validated non-negative, `--window` non-negative.
- `TotpCommand.cs` — the `totp` group with `generate`/`verify`/`remaining`. Constructs
  `TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()))`. `--period` validated > 0.
  `remaining` uses a 16-byte placeholder secret purely to construct the service, since
  `GetRemainingSeconds` depends only on the period + current time (documented inline).
- `OtpCommand.cs` — the `otp` group with `secret`/`uri`/`parse`. `secret` reuses the shared
  `OutputWriter` (raw bytes to `--out`, else encoded text). `uri` calls `OtpProvisioning.BuildUri`
  (issuer optional, `--account` required). `parse` resolves the URI from `--uri` or stdin, calls
  `OtpProvisioning.ParseUri`, and prints `key: value` lines to stdout (secret re-encoded per
  `--secret-encoding`, default base32).

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `hotp`, `totp`, and `otp` (after `rand`); doc
  comment updated with the OTP-phase clause.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE06 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `hotp`, `totp` (generate/verify/remaining), `otp secret\|uri\|parse` implemented | ✅ all subcommands present and wired |
| RFC spot-check | ✅ HOTP RFC 4226 vectors (counters 0–4) reproduce exactly: 755224, 287082, 359152, 969429, 338314 |
| URI build↔parse round-trip | ✅ `otp uri` → `otp parse` recovers issuer/account/algo/digits/period and the exact secret; also verified via stdin pipe |
| Verify-false semantics | ✅ wrong code → `Cryptographic failure` on stderr, exit 1 (HOTP and TOTP) |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build src/Enigma.Cryptography.Cli/…csproj` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in earlier phases, not a project issue. The `MTP0001` line is a pre-existing
  test-tooling info message, not a compiler warning.)
- **Manual invocation** (built `enigma-crypto`) — all pass:
  - **hotp:** RFC 4226 vectors (SHA-1, 6-digit) match for counters 0–4; `verify` valid → exit 0 with
    matched counter; wrong code → exit 1; `--window 5` matches a code at counter+3; SHA-256/8-digit
    generate→verify round-trip; digits 3 → exit 2; `--algo md5` rejected (exit 2); `--counter -1` → exit 2.
  - **totp:** generate→verify round-trip (base32 secret, default period/window) → exit 0; wrong code →
    exit 1; SHA-512 round-trip; `remaining` prints seconds (no secret needed), `--period 60` honoured.
  - **otp secret:** default → 20 bytes as 32 base32 chars; `--size 10` → exit 2.
  - **otp uri / parse:** builds `otpauth://totp/Example:alice%40example.com?secret=…&issuer=…&algorithm=SHA1&digits=6&period=30`;
    `parse --uri …` and `otp uri | otp parse` both recover all fields and the exact secret.
  - **root help** lists `hotp`, `totp`, `otp`.

## Deviations & follow-ups

- **No `--timestamp` option for TOTP.** TOTP always uses the current UTC time, mirroring the Desktop app
  (FEATURE-002 PHASE06) and keeping the phase scope tight. This means RFC 6238's fixed-time test vectors
  can't be reproduced from the CLI — the RFC spot-check was satisfied via HOTP (RFC 4226), which is
  deterministic. A `--time`/`--at` option (the library's `Generate`/`Verify` already accept an optional
  `DateTimeOffset`) is a sensible, low-cost future enhancement for scripted/deterministic TOTP.
- **`totp remaining` uses a placeholder secret.** `GetRemainingSeconds` is secret-independent but the
  service is constructed through the factory, which requires a (non-null) secret; a 16-byte zero array is
  passed purely to instantiate it. This keeps the time-step math in the library rather than duplicating it
  in the CLI. `remaining` therefore takes only `--period`.
- **Verify-false maps to exit 1 via `InvalidCipherTextException`.** There is no dedicated
  "verification failed" exception in the CLI; throwing `InvalidCipherTextException` is the established path
  to the cryptographic-failure exit code (per the plan's exit-code defaults and `CommandExecution`).
- **Secret is inline-only** (`--secret`, encoded), matching the HMAC `--key` pattern — no `--in`/stdin for
  the secret. UTF-8 secret entry (offered by the Desktop page) is intentionally omitted; the CLI's
  encoding tokens are hex/base64/base32, and base32 is the OTP norm.
- **`otp uri`/`otp parse` are stdout-only** (no `--out`): both produce short single-/few-line text, easily
  redirected or piped (the `otp uri | otp parse` round-trip is verified). Only `otp secret` supports
  `--out` (raw bytes), consistent with `rand`.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI sources.
  No action taken (recommendation-only per the workflow).
