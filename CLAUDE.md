# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Build
dotnet build

# Run all tests
dotnet test

# Run tests for a specific project
dotnet test src/UnitTests/UnitTests.csproj

# Run a single test class
dotnet test --filter "FullyQualifiedName~AesCbcTests"

# Pack NuGet package
dotnet pack
```

## Architecture

**Enigma.Cryptography** is a .NET cryptography library wrapping [BouncyCastle](https://www.bouncycastle.org/) with clean abstractions. It targets `netstandard2.0`, `net8.0`, and `net10.0`; tests run on `net10.0`.

### Consistent Pattern: Service + Factory

Every cryptographic feature follows this structure:

- `IXxxService` / `XxxService` — performs the operation (encrypt, decrypt, hash, sign, etc.)
- `IXxxServiceFactory` / `XxxServiceFactory` — creates service instances

For block ciphers there are additional internal factories:
- `IBlockCipherEngineFactory` — creates BouncyCastle cipher engines
- `IBlockCipherPaddingFactory` — creates padding instances
- `IBlockCipherParametersFactory` — creates cipher parameters

### Key Design Decisions

- Stream-based modules (BlockCiphers, StreamCiphers, Hash) are **async** (`Task`-based) and accept `Stream` inputs/outputs (enabling large-file processing). Byte[]-based modules (KDF, PublicKey, PQC, Padding, DataEncoding) are synchronous.
- Async stream-based modules support `IProgress<int>` for progress reporting (reports per-chunk byte deltas, not cumulative totals) and `CancellationToken` for cancellation
- KDF methods do not clear caller-provided input arrays; callers own input lifetime and are responsible for clearing sensitive data (e.g. password bytes) when no longer needed
- Internal buffer pooling uses `ArrayPool<byte>.Shared` for memory efficiency
- Stateless serialization operations (PEM/DER/PFX load/save, certificate inspection) live in static utility classes (`PemUtils`, `X509Utils`), while operations requiring configuration (generation, signing, validation) live in services
- All crypto delegates to **BouncyCastle.Cryptography v2.6.2**; this library is purely an abstraction layer

### Modules

| Namespace | Description |
|-----------|-------------|
| `BlockCiphers` | AES, DES, 3DES, Blowfish, Twofish, Serpent, Camellia, CAST-128, IDEA, SEED, ARIA, SM4 — CBC, ECB, SIC/CTR, GCM modes |
| `StreamCiphers` | ChaCha20 (including RFC 7539), Salsa20 |
| `Hash` | MD5, SHA-1, SHA-256, SHA-512, SHA-3 |
| `Hmac` | HMAC-SHA1, HMAC-SHA256, HMAC-SHA512 (sync byte[] and async streaming) |
| `Otp` | HOTP (RFC 4226), TOTP (RFC 6238), otpauth URI provisioning |
| `KDF` | PBKDF2, Argon2 |
| `PublicKey` | RSA encryption (PKCS#1 v1.5 + OAEP) and signing |
| `PQC` | ML-DSA (CRYSTALS-Dilithium), ML-KEM (CRYSTALS-Kyber) |
| `X509` | Self-signed certificate generation, CSR (PKCS#10), certificate issuance, chain validation |
| `Padding` | PKCS7, ISO 7816-4, ISO 10126, X9.23 |
| `DataEncoding` | Base64, Hex, Base32 (RFC 4648) |
| `Extensions` | `StreamExtensions` (read/write typed values), `EncodingExtensions` (UTF-8 helpers) |
| `Utils` | `PemUtils` (load/save PEM keys), `X509Utils` (load/save/inspect X.509 certificates — PEM, DER, PFX), `RandomUtils` (secure random bytes) |

### Companion applications

The solution also ships two end-user apps that reference the library directly (no shared layer — deliberate dogfooding, so they track the in-development API):

- `src/Enigma.Cryptography.Desktop` — an [Avalonia](https://avaloniaui.net/) desktop GUI with one page per module.
- `src/Enigma.Cryptography.Cli` (AssemblyName `enigma-crypto`) — a `System.CommandLine` CLI exposing every module as a subcommand; see its `README.md` for the command reference.

Both target `net10.0` and are `IsPackable=false`; only the core library is packed to NuGet.

### Tests

Tests use **xUnit v3** with `[Theory]` / `[MemberData]` driven by CSV test vectors. Each CSV file contains the expected input/output pairs for a given algorithm. CSV files and PEM key files are copied to the output directory at build time.

C# language version is **14** (latest); nullable reference types are enabled throughout.

### Build infrastructure

Solution-wide build settings are centralized, not duplicated per project:

- `global.json` pins the **.NET 10 SDK** (`10.0.100`, `rollForward: latestFeature`).
- `Directory.Build.props` sets shared metadata (`Authors`, `Copyright`, `LangVersion`, `Nullable`) and enforces `TreatWarningsAsErrors` **and** `EnforceCodeStyleInBuild` across every project — builds fail on any warning or on the `warning`-level `.editorconfig` style rules. `.editorconfig` holds the naming/style ruleset.
- `Directory.Packages.props` enables **Central Package Management**: every NuGet version is declared once there as a `<PackageVersion>`, and project `<PackageReference>`s carry no `Version`.
- Packaging is **not** produced by `dotnet build`; produce the NuGet package explicitly with `dotnet pack`.
