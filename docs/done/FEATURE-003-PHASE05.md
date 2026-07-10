# FEATURE-003-PHASE05 — Encoding & utilities commands — DONE

## Summary

Added the encoding and developer-utility commands to the `enigma-crypto` CLI, completing the
non-crypto toolbox that the earlier phases' commands lean on:

- **`encode base64|hex|base32`** — render raw input bytes as encoded text (RFC 4648). Input from an
  `--in` file (raw), inline `--text` (UTF-8) or `--value` (decoded per `--in-encoding`, which lets one
  codec transcode into another), or stdin (raw). The encoded string goes to stdout, or to an `--out`
  file as UTF-8 text.
- **`decode base64|hex|base32`** — parse encoded text back to raw bytes. Input from `--in` (file text),
  inline `--value`, or stdin (whitespace-trimmed). Decoded bytes are written raw to `--out`; with no
  file they are re-encoded for display on stdout via `--encoding` (default hex), honouring the CLI's
  "no raw bytes on stdout" contract.
- **`pad` / `unpad`** — apply or remove block padding (`--scheme none|pkcs7|iso7816|x923`, default
  pkcs7) up to `--block-size` (1–255, default 16). Byte-level small-data operations that reuse the
  shared raw-byte I/O (raw output to `--out`, encoded text on stdout).
- **`container build|inspect`** — build and inspect the library's length-value (LV) and
  tag-length-value (TLV) byte containers (`StreamExtensions`). `build` frames repeated `--entry`
  values (`--framing lv|tlv`, `--value-encoding` for each entry, TLV entries as `<tag>:<value>`) into a
  blob; `inspect` walks a blob and prints each entry's index, tag (TLV), length, hex, and a safe UTF-8
  preview, with a parsed-count summary to stderr.

Defaults and scheme choices mirror the Desktop app (FEATURE-002 PHASE05): PKCS7 default padding, block
size 16, ISO 10126 intentionally omitted (it needs a SecureRandom the standalone `IPaddingService`
cannot supply); LV/TLV framing with a ushort tag. The library encoding/padding services and the
`StreamExtensions` LV/TLV helpers are used directly (no DI), consistent with the earlier phases. **No
library code changed.**

`rand` was already delivered complete in PHASE01 (as the scaffolding smoke command) and is listed under
this phase in the plan; it required no further work and was left unchanged.

## Files / modules touched

**Created — `src/Enigma.Cryptography.Cli/Commands/`:**
- `EncodeCommand.cs` — the `encode` group; one subcommand per codec, generated from
  `OutputEncodingParser.Tokens`. Reuses the PHASE01 `InputResolver` for raw input (file/inline/stdin,
  `--text`/`--value` mutually exclusive) and the `OutputEncodingParser` services for encoding. Because an
  encode's *result is text*, output uses a small local `WriteTextAsync` (stdout line, or `--out` as UTF-8)
  rather than the raw-bytes `OutputWriter`.
- `DecodeCommand.cs` — the `decode` group; one subcommand per codec. Resolves the encoded text via
  `InputResolver` (file/`--value`/stdin), UTF-8-decodes and trims it, decodes with the library service,
  and writes raw bytes to `--out` or re-encoded text to stdout via the shared `OutputWriter`
  (`--encoding`, default hex). Empty input → usage error.
- `PadCommand.cs` — the `pad` and `unpad` top-level commands, built by one shared private `Create(...)`
  parameterised by an `unpad` flag (so both share the identical option set and handler). Scheme token →
  `IPaddingService` via a `private static` switch with a defensive default arm. Reuses `InputResolver` +
  `OutputWriter`; `--block-size` validated to 1–255.
- `ContainerCommand.cs` — the `container` group with `build` and `inspect`. `build` writes each `--entry`
  via `WriteLengthValue`/`WriteTagLengthValue`; `inspect` walks `ReadLengthValue`/`ReadTagLengthValue`
  until end-of-stream, printing each entry (already-parsed entries stay printed if a later one is
  malformed, then a `UsageException` reports where it stopped). Helpers: `ParseTlvEntry` (`<tag>:<value>`,
  split on first `:` — safe as encoded values contain no colon), `DecodeValue` (empty entry → zero-length
  value), and `SafeUtf8Preview` (control chars → `.` so previews never disturb the terminal).

**Modified:**
- `CliApplication.cs` — `BuildRootCommand()` now adds `encode`, `decode`, `pad`, `unpad`, and `container`
  (between `kdf` and `rand`); doc comment updated.
- `docs/roadmap.md`, `docs/plan/FEATURE-003.md` — PHASE05 → `IN PROGRESS` → `DONE`.

## Acceptance criteria

| Criterion | Result |
|-----------|--------|
| `encode`/`decode` (base64/hex/base32) implemented | ✅ file, inline, piped, and transcode forms all work |
| `echo -n hi \| enigma-crypto encode base64` and decode round-trip | ✅ `hi` → `aGk=`; `decode base64 --out` recovers raw `hi` |
| `pad` / `unpad` implemented with scheme + `--block-size` | ✅ pkcs7/iso7816/x923 pad↔unpad round-trips; none supported |
| `rand`, `container build\|inspect` implemented | ✅ `rand` (PHASE01) intact; LV & TLV build↔inspect round-trip |
| Build clean | ✅ `dotnet build` — 0 warnings, 0 errors (`TreatWarningsAsErrors=true`) |
| Existing library tests still pass | ✅ `dotnet test src/UnitTests` — 1344 passed, 0 failed |

## Build / test evidence

- **Build:** `dotnet build Enigma.Cryptography.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet test src/UnitTests/UnitTests.csproj` → `Passed! Failed: 0, Passed: 1344, Total: 1344`.
  (Requires `DOTNET_ROOT=/home/jo/.dotnet` in this shell so the xUnit v3 apphost finds the runtime — the
  same environment quirk noted in earlier phases, not a project issue.)
- **Manual invocation** (built `enigma-crypto`, 37-check script — all pass):
  - `--help`/`--version` exit 0; `encode`, `container` appear in root help.
  - **encode:** stdin/`--text`/`--in` of `hi` → base64 `aGk=`, hex `6869`, base32 `NBUQ====`;
    transcode `--value 6869 --in-encoding hex` → base64 `aGk=`; `--out` writes the encoded text.
  - **decode:** `aGk=` → stdout hex `6869`; `--encoding base64` → `aGk=`; `--out` recovers raw `hi`;
    from file works; malformed input → exit 2; empty input → exit 2.
  - **pad/unpad:** `0011` pkcs7/bs8 → `0011060606060606`; iso7816 → `0011800000000000`; x923 →
    `0011000000000006`; each unpads back to `0011`; `pad|unpad` round-trips `hi`; `--block-size` 0 and
    300 → exit 2; unpad corrupted padding → exit 1 (`InvalidCipherTextException`).
  - **container:** LV build of `hi`+`abc` → exact `02000000686903000000616263` (little-endian lengths);
    inspect shows both entries with correct previews and `Parsed 2 entries`; TLV build/inspect preserves
    tags 1 and 2; TLV entry without `:` → exit 2; tag > 65535 → exit 2; truncated container → exit 2;
    no `--entry` → exit 2.
  - **rand:** `rand --size 4 --encoding hex` → 8 hex chars.

## Deviations & follow-ups

- **`encode --out` writes text, not raw bytes.** Unlike the crypto commands (whose result is binary, so
  `--out` is raw), an encode's result *is* text; `--out` therefore writes the encoded string as UTF-8.
  Documented in the option help.
- **`decode` to stdout re-encodes.** To keep the global "no raw bytes on stdout" contract, `decode`
  without `--out` renders the decoded bytes via `--encoding` (default hex). The true raw bytes are
  obtained with `--out <file>`. This is consistent with every other binary-producing command.
- **Codec exposed as subcommands (`encode base64`), not a positional argument.** Matches the plan's
  acceptance syntax and the existing house style (options + subcommand groups, e.g. `kdf pbkdf2`); the
  repo uses no positional `Argument<>` anywhere.
- **ISO 10126 padding omitted** — same reason as the Desktop app: the standalone `IPaddingService` has no
  way to receive the SecureRandom that scheme requires. `pad`/`unpad` offer none/pkcs7/iso7816/x923.
- **Container `inspect` output.** Entry lines go to stdout (the result); the parsed-count summary goes to
  stderr (diagnostic). On a malformed/truncated blob, entries parsed before the fault remain printed and a
  usage error (exit 2) reports how far parsing got — mirroring the Desktop Stream Tools page.
- **TLV `--entry` parsing** splits on the first `:` only; this is unambiguous because hex/base64/base32
  encoded values never contain a colon.
- **Container `inspect` decodes fully into memory** (`--value`/`--in`/stdin buffered), consistent with the
  byte[]-based shared I/O layer; large-file streaming remains the feature-wide future enhancement.
- **Line endings:** no CRLF/LF churn observed — new files are LF, consistent with the existing CLI
  sources. No action taken (recommendation-only per the workflow).
