# enigma-crypto

`enigma-crypto` is a cross-platform command-line interface that exposes every module of the
[Enigma.Cryptography](../../README.md) library as a scriptable subcommand — block and stream ciphers, hashing, HMAC,
key derivation, data encoding, padding, byte containers, random bytes, one-time passwords, RSA, post-quantum
signatures/KEM, and X.509 certificates. Each command calls the library's factories and services directly (there is no
intermediate abstraction layer), so the tool doubles as an executable usage reference for the library itself. This
document describes version **4.4.0**.

## Installation / build

The CLI ships as a project in the solution. Build it from the repository root and run it through `dotnet run`:

```shell
dotnet build src/Enigma.Cryptography.Cli
dotnet run --project src/Enigma.Cryptography.Cli -- --help
dotnet run --project src/Enigma.Cryptography.Cli -- hash --algo sha256 --text abc
```

Everything after `--` is passed to the tool. The compiled assembly/executable is named **`enigma-crypto`**; once built
you can invoke it directly:

```shell
dotnet src/Enigma.Cryptography.Cli/bin/Debug/net10.0/enigma-crypto.dll --help
```

Throughout this document, `enigma-crypto` stands for whichever of those invocations you prefer.

## I/O conventions

Most data commands share one input/output model so that flows compose predictably in shell pipelines.

**Input precedence.** For a command that reads data, the input source is resolved in this order:

1. `--in <file>` — read raw bytes from a file. Takes precedence over everything else.
2. Inline `--text <string>` (interpreted as UTF-8) **or** `--value <encoded>` (decoded with `--in-encoding`,
   hex by default). `--text` and `--value` are mutually exclusive.
3. Standard input — used when none of the above are given.

**Output.** With `--out <file>` the command writes **raw bytes** to that file. Without `--out`, the result is written
to standard output as **encoded text** using `--encoding` (`-e`). Hex is the default; `hex`, `base64`, and `base32` are
accepted for byte-producing commands, while digest/signature commands restrict `-e` to `hex` or `base64`.

**Keys, IVs, nonces, AAD, salts, secrets.** These are decoded with their own encoding switch (`--key-encoding`,
`--salt-encoding`, `--secret-encoding`, …), which defaults to `hex` — except OTP secrets, whose encoding defaults to
`base32`.

**Diagnostics and progress.** Results go to standard output; diagnostics, errors, and progress go to standard error.
The `--progress` flag (block/stream/hash/hmac) reports per-chunk byte deltas to standard error, so it never pollutes
piped output. Streamed operations honour **Ctrl-C**, cancelling cleanly with exit code 130.

### Shared input options

These options appear on nearly every data command (exact wording as shown by `--help`):

| Option | Description |
|--------|-------------|
| `-i, --in <in>` | Read input bytes from this file. Takes precedence over inline args and stdin. |
| `--text <text>` | Inline input as UTF-8 text (mutually exclusive with `--value`). |
| `--value <value>` | Inline input as an encoded value, decoded with `--in-encoding` (mutually exclusive with `--text`). |
| `--in-encoding <base32\|base64\|hex>` | Encoding of `--value`: hex, base64, or base32 (default hex). `[default: hex]` |

### Shared output options

| Option | Description |
|--------|-------------|
| `-o, --out <out>` | Write raw output bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <…>` | Output encoding for stdout (default hex). `[default: hex]` Value set is `hex\|base64\|base32` for byte-data commands, `hex\|base64` for digest/signature commands. |

Command sections below list the options specific to each command and note where the shared options apply or deviate.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Cryptographic failure — wrong key/credential, tampered ciphertext, failed GCM tag, or a verify/validate that returned false |
| 2 | Usage / I/O / other error (bad options, unreadable file, malformed input) |
| 130 | Operation cancelled (Ctrl-C) |

## Commands

The command groups below appear in the same order as `enigma-crypto --help`.

### block

Block cipher encryption/decryption (AES, Serpent, … in ECB/CBC/SIC/GCM modes). Subcommands: `encrypt`, `decrypt` —
both take the identical option set.

#### `block encrypt` / `block decrypt`

| Option | Description |
|--------|-------------|
| `-a, --algo <3des\|aes\|aria\|blowfish\|camellia\|cast5\|des\|idea\|seed\|serpent\|sm4\|twofish>` | **(REQUIRED)** Cipher algorithm. |
| `-m, --mode <cbc\|ecb\|gcm\|sic>` | **(REQUIRED)** Mode of operation: ecb, cbc, sic (CTR), or gcm. |
| `--padding <iso10126\|iso7816\|pkcs7\|x923>` | Padding for ecb/cbc (default pkcs7). Ignored for sic/gcm. `[default: pkcs7]` |
| `-k, --key <key>` | **(REQUIRED)** Secret key, encoded per `--key-encoding`. |
| `--iv, --nonce <iv>` | IV (cbc) / nonce (sic, gcm), encoded per `--key-encoding`. Required for every mode except ecb. |
| `--key-encoding <base32\|base64\|hex>` | Encoding of `--key`, `--iv/--nonce` and `--aad` (default hex). `[default: hex]` |
| `--mac-size <mac-size>` | GCM authentication tag size in bits (default 128); must be a multiple of 8 between 32 and 128. Ignored for other modes. `[default: 128]` |
| `--aad <aad>` | GCM additional authenticated data, encoded per `--key-encoding`. Ignored for other modes. |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| _shared output options_ | `--out`, `--encoding` (`hex\|base64\|base32`), plus `--progress`. |

```shell
# AES-256-CBC round-trip (32-byte key, 16-byte IV, both hex)
$ enigma-crypto block encrypt -a aes -m cbc \
    -k 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    --iv 000102030405060708090a0b0c0d0e0f --text "secret message"
f696c57bff08ba0d933cb6c747254bad

$ enigma-crypto block decrypt -a aes -m cbc \
    -k 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    --iv 000102030405060708090a0b0c0d0e0f \
    --value f696c57bff08ba0d933cb6c747254bad --encoding base64
c2VjcmV0IG1lc3NhZ2U=
```

For GCM, pass a 12-byte `--nonce`, optionally `--aad` and `--mac-size` (a multiple of 8 between 32 and 128 bits;
an out-of-range value is rejected with exit code 1); a wrong key, nonce, AAD, or tampered ciphertext makes
decrypt fail with exit code 1.

### stream

Stream cipher encryption/decryption (ChaCha20 RFC 7539, ChaCha20, Salsa20). Subcommands: `encrypt`, `decrypt` — same
option set.

#### `stream encrypt` / `stream decrypt`

| Option | Description |
|--------|-------------|
| `-a, --algo <chacha20\|chacha20-rfc7539\|salsa20>` | **(REQUIRED)** Cipher algorithm. |
| `-k, --key <key>` | **(REQUIRED)** Secret key, encoded per `--key-encoding`. |
| `-n, --nonce <nonce>` | **(REQUIRED)** Nonce, encoded per `--key-encoding`. |
| `--key-encoding <base32\|base64\|hex>` | Encoding of `--key` and `--nonce` (default hex). `[default: hex]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| _shared output options_ | `--out`, `--encoding` (`hex\|base64\|base32`), plus `--progress`. |

```shell
# ChaCha20-RFC7539: 32-byte key, 12-byte nonce
$ enigma-crypto stream encrypt -a chacha20-rfc7539 \
    -k 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -n 000000000000000000000000 --text "hello stream"
51984711b6e56a1effd8621a

$ enigma-crypto stream decrypt -a chacha20-rfc7539 \
    -k 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -n 000000000000000000000000 --value 51984711b6e56a1effd8621a --encoding base64
aGVsbG8gc3RyZWFt
```

### hash

Compute a cryptographic digest (MD5, SHA-1, SHA-256, SHA-512, SHA-3). Single command (no subcommands).

| Option | Description |
|--------|-------------|
| `-a, --algo <md5\|sha1\|sha256\|sha3\|sha512>` | **(REQUIRED)** Digest algorithm. |
| `--bits <224\|256\|384\|512>` | SHA-3 output size in bits (default 512). Ignored for other algorithms. `[default: 512]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw digest bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |
| `--progress` | Report progress to standard error while processing. |

```shell
$ echo -n abc | enigma-crypto hash --algo sha256
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

$ echo -n abc | enigma-crypto hash --algo sha3 --bits 256
3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532
```

### hmac

Compute a keyed-hash MAC (HMAC-SHA1, HMAC-SHA256, HMAC-SHA512). Single command.

| Option | Description |
|--------|-------------|
| `-a, --algo <sha1\|sha256\|sha512>` | **(REQUIRED)** HMAC digest algorithm. |
| `-k, --key <key>` | **(REQUIRED)** Secret key, encoded per `--key-encoding`. |
| `--key-encoding <base32\|base64\|hex>` | Encoding of `--key` (default hex). `[default: hex]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw digest bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |
| `--progress` | Report progress to standard error while processing. |

```shell
# --key here is the hex for the ASCII string "key"
$ enigma-crypto hmac --algo sha256 --key 6b6579 --text "message"
6e9ef29b75fffc5b7abae527d58fdadb2fe42e7219011976917343065f58ed4a
```

### kdf

Password-based key derivation (PBKDF2, Argon2). Subcommands: `pbkdf2`, `argon2`.

#### `kdf pbkdf2`

Derive a key with PBKDF2 (HMAC-SHA1).

| Option | Description |
|--------|-------------|
| `-i, --iterations <iterations>` | Iteration count (default 600000, OWASP 2023 recommendation). `[default: 600000]` |
| `-p, --password <password>` | **(REQUIRED)** Password to derive the key from (UTF-8). Visible in process args/history. |
| `--salt <salt>` | **(REQUIRED)** Salt, encoded per `--salt-encoding`. |
| `--salt-encoding <base32\|base64\|hex>` | Encoding of `--salt` (default hex). `[default: hex]` |
| `-s, --size <size>` | Derived-key length in bytes (default 32). `[default: 32]` |
| `-o, --out <out>` | Write the raw derived key to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

```shell
# Lower iterations shown for a fast, reproducible demo; use the default in production
$ enigma-crypto kdf pbkdf2 --password "correct horse" --salt 0011223344556677 --iterations 1000 --size 16
15361e19bd8b539f93cb0b5ea947ff94
```

#### `kdf argon2`

Derive a key with Argon2 (memory-hard).

| Option | Description |
|--------|-------------|
| `-i, --iterations <iterations>` | Iteration count / time cost (default 10). `[default: 10]` |
| `--parallelism <parallelism>` | Degree of parallelism (default 4). `[default: 4]` |
| `--memory-pow2 <memory-pow2>` | Memory cost as a power-of-two exponent (16 -> 64 MiB). Default 16. `[default: 16]` |
| `--variant <argon2d\|argon2i\|argon2id>` | Argon2 variant (default argon2id). `[default: argon2id]` |
| `--argon2-version <1.0\|1.3>` | Argon2 version: 1.0 or 1.3 (default 1.3). `[default: 1.3]` |
| `-p, --password <password>` | **(REQUIRED)** Password to derive the key from (UTF-8). Visible in process args/history. |
| `--salt <salt>` | **(REQUIRED)** Salt, encoded per `--salt-encoding`. |
| `--salt-encoding <base32\|base64\|hex>` | Encoding of `--salt` (default hex). `[default: hex]` |
| `-s, --size <size>` | Derived-key length in bytes (default 32). `[default: 32]` |
| `-o, --out <out>` | Write the raw derived key to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

```shell
$ enigma-crypto kdf argon2 --password "correct horse" --salt 0011223344556677 --size 16
2967a1cf5cbdb48a022d66f9e25f3ba2
```

### encode

Encode raw bytes as Base64, Hex, or Base32 text. Subcommands: `hex`, `base64`, `base32` — same option set (the
subcommand chooses the output encoding, so there is no `--encoding`). Output goes to stdout, or to a UTF-8 text file
with `--out`.

#### `encode hex` / `encode base64` / `encode base32`

| Option | Description |
|--------|-------------|
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the encoded text to this file (as UTF-8) instead of standard output. |

```shell
$ echo -n hi | enigma-crypto encode base64
aGk=

$ echo -n hi | enigma-crypto encode hex
6869

$ echo -n hi | enigma-crypto encode base32
NBUQ====
```

### decode

Decode Base64, Hex, or Base32 text back to raw bytes. Subcommands: `hex`, `base64`, `base32`. The input is the encoded
text (`--in` file, inline `--value`, or stdin — there is **no** `--text`/`--in-encoding` here). By default the decoded
bytes are re-encoded to stdout with `-e` (hex default); use `--out` to write the raw bytes to a file.

#### `decode hex` / `decode base64` / `decode base32`

| Option | Description |
|--------|-------------|
| `-i, --in <in>` | Read the encoded text from this file. Takes precedence over `--value` and stdin. |
| `--value <value>` | Inline encoded text to decode. |
| `-o, --out <out>` | Write the decoded raw bytes to this file instead of re-encoded text on stdout. |
| `-e, --encoding <base32\|base64\|hex>` | Encoding used to render decoded bytes on stdout (default hex). Raw bytes are only written to `--out`. `[default: hex]` |

```shell
$ enigma-crypto decode base64 --value aGk=
6869

# render the decoded hex bytes as base64 instead
$ enigma-crypto decode hex --value 6869 -e base64
aGk=
```

### pad

Apply block padding to data. Single command.

| Option | Description |
|--------|-------------|
| `-s, --scheme <iso7816\|none\|pkcs7\|x923>` | Padding scheme (default pkcs7). `[default: pkcs7]` |
| `-b, --block-size <block-size>` | Block size in bytes, 1-255 (default 16). `[default: 16]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| _shared output options_ | `--out`, `--encoding` (`hex\|base64\|base32`). |

```shell
# PKCS7-pad the 2 bytes of "hi" to an 8-byte block
$ enigma-crypto pad --text hi --block-size 8
6869060606060606
```

### unpad

Remove block padding from data. Same options as `pad`.

| Option | Description |
|--------|-------------|
| `-s, --scheme <iso7816\|none\|pkcs7\|x923>` | Padding scheme (default pkcs7). `[default: pkcs7]` |
| `-b, --block-size <block-size>` | Block size in bytes, 1-255 (default 16). `[default: 16]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| _shared output options_ | `--out`, `--encoding` (`hex\|base64\|base32`). |

```shell
# 6869 is the hex of "hi"
$ enigma-crypto unpad --value 6869060606060606 --block-size 8
6869
```

### container

Build and inspect length-value (LV) / tag-length-value (TLV) byte containers. Subcommands: `build`, `inspect`.

#### `container build`

| Option | Description |
|--------|-------------|
| `-f, --framing <lv\|tlv>` | Framing: lv (length-value) or tlv (tag-length-value). Default lv. `[default: lv]` |
| `--value-encoding <base32\|base64\|hex>` | Encoding of each `--entry` value (default hex). `[default: hex]` |
| `--entry <entry>` | **(REQUIRED)** A container entry (repeatable). LV: an encoded value. TLV: `<tag>:<value>` with tag 0-65535. |
| `-o, --out <out>` | Write the raw container bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base32\|base64\|hex>` | Output encoding for stdout (default hex). `[default: hex]` |

#### `container inspect`

| Option | Description |
|--------|-------------|
| `-f, --framing <lv\|tlv>` | Framing: lv (length-value) or tlv (tag-length-value). Default lv. `[default: lv]` |
| `-i, --in <in>` | Read the raw container bytes from this file. Takes precedence over `--value` and stdin. |
| `--value <value>` | Inline container bytes as an encoded value, decoded with `--in-encoding`. |
| `--in-encoding <base32\|base64\|hex>` | Encoding of `--value` (default hex). `[default: hex]` |

```shell
# TLV: two tagged entries (values are hex of "Hello" and "World")
$ enigma-crypto container build --framing tlv --entry "1:48656c6c6f" --entry "2:576f726c64"
01000500000048656c6c6f020005000000576f726c64

$ enigma-crypto container inspect --framing tlv --value 01000500000048656c6c6f020005000000576f726c64
#0  tag=1  len=5  hex=48656c6c6f  utf8="Hello"
#1  tag=2  len=5  hex=576f726c64  utf8="World"
Parsed 2 entries.
```

### rand

Generate cryptographically secure random bytes. Single command.

| Option | Description |
|--------|-------------|
| `-s, --size <size>` | **(REQUIRED)** Number of random bytes to generate. |
| `-e, --encoding <base32\|base64\|hex>` | Output encoding for stdout (default hex). `[default: hex]` |
| `-o, --out <out>` | Write raw random bytes to this file instead of encoded text on stdout. |

```shell
$ enigma-crypto rand --size 16
064454c31b58d0fdeba81e1d1e90f7f1   # value differs on every run
```

### hotp

Counter-based one-time passwords (HOTP, RFC 4226). Subcommands: `generate`, `verify`. Note the OTP secret encoding
defaults to **base32**.

#### `hotp generate`

| Option | Description |
|--------|-------------|
| `-s, --secret <secret>` | **(REQUIRED)** Shared secret, encoded per `--secret-encoding`. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding of `--secret` (default base32). `[default: base32]` |
| `-d, --digits <digits>` | Number of digits in the code: 4 to 9 (default 6). `[default: 6]` |
| `-a, --algo <sha1\|sha256\|sha512>` | HMAC hash algorithm (default sha1). `[default: sha1]` |
| `-c, --counter <counter>` | **(REQUIRED)** Counter (moving factor). Must be non-negative. |

#### `hotp verify`

Verify an HOTP code against a counter (a non-match exits 1).

| Option | Description |
|--------|-------------|
| `-s, --secret <secret>` | **(REQUIRED)** Shared secret, encoded per `--secret-encoding`. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding of `--secret` (default base32). `[default: base32]` |
| `-d, --digits <digits>` | Number of digits: 4 to 9 (default 6). `[default: 6]` |
| `-a, --algo <sha1\|sha256\|sha512>` | HMAC hash algorithm (default sha1). `[default: sha1]` |
| `-c, --counter <counter>` | **(REQUIRED)** Counter to check from. Must be non-negative. |
| `--code <code>` | **(REQUIRED)** The code to verify. |
| `-w, --window <window>` | Forward look-ahead: counters counter..counter+window are checked (default 0). `[default: 0]` |

```shell
# RFC 4226 test secret (base32); counter 0 yields 755224
$ enigma-crypto hotp generate --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0
755224

$ enigma-crypto hotp verify --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --code 755224
Valid. Matched counter 0.

$ enigma-crypto hotp verify --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --code 000000
Cryptographic failure: The code did not match any counter in the window.   # exit code 1
```

### totp

Time-based one-time passwords (TOTP, RFC 6238). Subcommands: `generate`, `verify`, `remaining`.

#### `totp generate`

| Option | Description |
|--------|-------------|
| `-s, --secret <secret>` | **(REQUIRED)** Shared secret, encoded per `--secret-encoding`. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding of `--secret` (default base32). `[default: base32]` |
| `-d, --digits <digits>` | Number of digits: 4 to 9 (default 6). `[default: 6]` |
| `-a, --algo <sha1\|sha256\|sha512>` | HMAC hash algorithm (default sha1). `[default: sha1]` |
| `-p, --period <period>` | Time step in seconds. Must be greater than zero (default 30). `[default: 30]` |

#### `totp verify`

Verify a TOTP code against the current time (a non-match exits 1).

| Option | Description |
|--------|-------------|
| `-s, --secret <secret>` | **(REQUIRED)** Shared secret, encoded per `--secret-encoding`. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding of `--secret` (default base32). `[default: base32]` |
| `-d, --digits <digits>` | Number of digits: 4 to 9 (default 6). `[default: 6]` |
| `-a, --algo <sha1\|sha256\|sha512>` | HMAC hash algorithm (default sha1). `[default: sha1]` |
| `-p, --period <period>` | Time step in seconds (default 30). `[default: 30]` |
| `--code <code>` | **(REQUIRED)** The code to verify. |
| `-w, --window <window>` | Symmetric drift window: this many steps on each side are checked (default 1). `[default: 1]` |

#### `totp remaining`

Report the seconds left in the current TOTP time step.

| Option | Description |
|--------|-------------|
| `-p, --period <period>` | Time step in seconds. Must be greater than zero (default 30). `[default: 30]` |

```shell
$ enigma-crypto totp remaining
27   # seconds until the current code rolls over

# Generate then immediately verify (values are time-dependent)
$ CODE=$(enigma-crypto totp generate --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
$ enigma-crypto totp verify --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --code "$CODE"
Valid. Matched time step 59450428.
```

### otp

OTP secret generation and `otpauth://` provisioning URIs. Subcommands: `secret`, `uri`, `parse`.

#### `otp secret`

Generate a random OTP secret.

| Option | Description |
|--------|-------------|
| `-s, --size <size>` | Number of random secret bytes. Must be at least 16 (default 20, 160-bit). `[default: 20]` |
| `-e, --encoding <base32\|base64\|hex>` | Output encoding for stdout (default base32). `[default: base32]` |
| `-o, --out <out>` | Write the raw secret bytes to this file instead of encoded text on stdout. |

#### `otp uri`

Build an `otpauth://totp/` provisioning URI.

| Option | Description |
|--------|-------------|
| `-s, --secret <secret>` | **(REQUIRED)** Shared secret, encoded per `--secret-encoding`. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding of `--secret` (default base32). `[default: base32]` |
| `-i, --issuer <issuer>` | Issuer (service name); optional but recommended. |
| `--account <account>` | **(REQUIRED)** Account name (e.g. the user's login or email). |
| `-d, --digits <digits>` | Number of digits: 4 to 9 (default 6). `[default: 6]` |
| `-p, --period <period>` | Time step in seconds (default 30). `[default: 30]` |
| `-a, --algo <sha1\|sha256\|sha512>` | HMAC hash algorithm (default sha1). `[default: sha1]` |

#### `otp parse`

Parse an `otpauth://` provisioning URI and print its fields.

| Option | Description |
|--------|-------------|
| `-u, --uri <uri>` | The `otpauth://` URI to parse. Read from stdin when omitted. |
| `--secret-encoding <base32\|base64\|hex>` | Encoding used to display the secret (default base32). `[default: base32]` |

```shell
$ enigma-crypto otp secret
XDNLXCG6XCX6TGDH7MFMBMIEP7GCCQKC   # value differs on every run

$ enigma-crypto otp uri --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --issuer "Example" --account "alice@example.com"
otpauth://totp/Example:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30

$ enigma-crypto otp uri --secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --issuer "Example" --account "alice@example.com" \
    | enigma-crypto otp parse
type: totp
issuer: Example
account: alice@example.com
algorithm: sha1
digits: 6
period: 30
secret: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
```

### rsa

RSA key generation, PKCS#1 encrypt/decrypt, and sign/verify. Subcommands: `keygen`, `encrypt`, `decrypt`, `sign`,
`verify`.

#### `rsa keygen`

| Option | Description |
|--------|-------------|
| `-s, --size <size>` | RSA key size in bits (default 2048, minimum 512). `[default: 2048]` |
| `--public-out <public-out>` | Write the public key PEM to this file (default: standard output). |
| `--private-out <private-out>` | Write the private key PEM to this file (default: standard output). |
| `--key-password <key-password>` | Encrypt the private key PEM with this password (AES-256-CBC). Omit for an unencrypted key. |

#### `rsa encrypt`

Encrypt a single block with an RSA public key (PKCS#1).

| Option | Description |
|--------|-------------|
| `-k, --public-key <public-key>` | **(REQUIRED)** Path to the PEM file holding the RSA public key. |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw result bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

#### `rsa decrypt`

Decrypt a single block with an RSA private key (PKCS#1).

| Option | Description |
|--------|-------------|
| `-k, --private-key <private-key>` | **(REQUIRED)** Path to the PEM file holding the RSA private key. |
| `--key-password <key-password>` | Password for an encrypted private-key PEM. Omit for an unencrypted key. |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw result bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

#### `rsa sign`

Sign data with an RSA private key.

| Option | Description |
|--------|-------------|
| `-k, --private-key <private-key>` | **(REQUIRED)** Path to the PEM file holding the RSA private key. |
| `--key-password <key-password>` | Password for an encrypted private-key PEM. Omit for an unencrypted key. |
| `-a, --algo <sha1\|sha256\|sha384\|sha512>` | Signature algorithm (default sha256). `[default: sha256]` |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw result bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

#### `rsa verify`

Verify an RSA signature against data (a non-match exits 1).

| Option | Description |
|--------|-------------|
| `-k, --public-key <public-key>` | **(REQUIRED)** Path to the PEM file holding the RSA public key. |
| `-a, --algo <sha1\|sha256\|sha384\|sha512>` | Signature algorithm (default sha256). `[default: sha256]` |
| `--signature <signature>` | The signature to verify, encoded per `--signature-encoding` (or use `--signature-file`). |
| `--signature-encoding <base64\|hex>` | Encoding of `--signature` (default hex). `[default: hex]` |
| `--signature-file <signature-file>` | Read the raw signature bytes from this file (mutually exclusive with `--signature`). |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |

```shell
$ enigma-crypto rsa keygen --size 2048 --public-out pub.pem --private-out priv.pem

# Encrypt / decrypt (single PKCS#1 block)
$ CT=$(enigma-crypto rsa encrypt --public-key pub.pem --text "hello rsa")
$ enigma-crypto rsa decrypt --private-key priv.pem --value "$CT" --encoding base64
aGVsbG8gcnNh

# Sign / verify
$ SIG=$(enigma-crypto rsa sign --private-key priv.pem --text "signed data")
$ enigma-crypto rsa verify --public-key pub.pem --text "signed data" --signature "$SIG"
Valid. The signature matches the data.

$ enigma-crypto rsa verify --public-key pub.pem --text "tampered" --signature "$SIG"
Cryptographic failure: The signature does not match the data.   # exit code 1
```

### mldsa

ML-DSA (post-quantum module-lattice signatures) key generation, sign, and verify. Subcommands: `keygen`, `sign`,
`verify`. The `--level` must be consistent across keygen/sign/verify for a given key.

#### `mldsa keygen`

| Option | Description |
|--------|-------------|
| `-l, --level <44\|65\|87>` | ML-DSA security level (default 65). Must match the key's level. `[default: 65]` |
| `--public-out <public-out>` | Write the public key PEM to this file (default: standard output). |
| `--private-out <private-out>` | Write the private key PEM to this file (default: standard output). |
| `--key-password <key-password>` | Encrypt the private key PEM with this password (AES-256-CBC). Omit for an unencrypted key. |

#### `mldsa sign`

| Option | Description |
|--------|-------------|
| `-l, --level <44\|65\|87>` | ML-DSA security level (default 65). Must match the key's level. `[default: 65]` |
| `-k, --private-key <private-key>` | **(REQUIRED)** Path to the PEM file holding the private key. |
| `--key-password <key-password>` | Password for an encrypted private-key PEM. Omit for an unencrypted key. |
| `--deterministic` | Sign deterministically (no per-signature randomness). |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw result bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

#### `mldsa verify`

Verify an ML-DSA signature against data (a non-match exits 1).

| Option | Description |
|--------|-------------|
| `-l, --level <44\|65\|87>` | ML-DSA security level (default 65). Must match the key's level. `[default: 65]` |
| `-k, --public-key <public-key>` | **(REQUIRED)** Path to the PEM file holding the public key. |
| `--signature <signature>` | The signature to verify, encoded per `--signature-encoding` (or use `--signature-file`). |
| `--signature-encoding <base64\|hex>` | Encoding of `--signature` (default hex). `[default: hex]` |
| `--signature-file <signature-file>` | Read the raw signature bytes from this file (mutually exclusive with `--signature`). |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |

```shell
$ enigma-crypto mldsa keygen --level 44 --public-out dsa_pub.pem --private-out dsa_priv.pem

$ SIG=$(enigma-crypto mldsa sign --level 44 --private-key dsa_priv.pem --text "pq message" --encoding base64)
$ enigma-crypto mldsa verify --level 44 --public-key dsa_pub.pem --text "pq message" \
    --signature "$SIG" --signature-encoding base64
Valid. The signature matches the data.
```

### mlkem

ML-KEM (post-quantum module-lattice key encapsulation) keygen, encapsulate, and decapsulate. Subcommands: `keygen`,
`encapsulate`, `decapsulate`.

#### `mlkem keygen`

| Option | Description |
|--------|-------------|
| `-l, --level <1024\|512\|768>` | ML-KEM security level (default 768). Must match the key's level. `[default: 768]` |
| `--public-out <public-out>` | Write the public key PEM to this file (default: standard output). |
| `--private-out <private-out>` | Write the private key PEM to this file (default: standard output). |
| `--key-password <key-password>` | Encrypt the private key PEM with this password (AES-256-CBC). Omit for an unencrypted key. |

#### `mlkem encapsulate`

Encapsulate a shared secret with an ML-KEM public key. Prints `encapsulation:` and `secret:` lines to stdout unless
`--encapsulation-out` / `--secret-out` redirect the raw bytes to files.

| Option | Description |
|--------|-------------|
| `-l, --level <1024\|512\|768>` | ML-KEM security level (default 768). Must match the key's level. `[default: 768]` |
| `-k, --public-key <public-key>` | **(REQUIRED)** Path to the PEM file holding the public key. |
| `--encapsulation-out <encapsulation-out>` | Write the raw encapsulation bytes to this file (default: encoded on stdout). |
| `--secret-out <secret-out>` | Write the raw shared-secret bytes to this file (default: encoded on stdout). |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout values: hex or base64 (default hex). `[default: hex]` |

#### `mlkem decapsulate`

Recover the shared secret from an encapsulation with an ML-KEM private key.

| Option | Description |
|--------|-------------|
| `-l, --level <1024\|512\|768>` | ML-KEM security level (default 768). Must match the key's level. `[default: 768]` |
| `-k, --private-key <private-key>` | **(REQUIRED)** Path to the PEM file holding the private key. |
| `--key-password <key-password>` | Password for an encrypted private-key PEM. Omit for an unencrypted key. |
| _shared input options_ | `--in`, `--text`, `--value`, `--in-encoding`. |
| `-o, --out <out>` | Write the raw result bytes to this file instead of encoded text on stdout. |
| `-e, --encoding <base64\|hex>` | Output encoding for stdout: hex or base64 (default hex). `[default: hex]` |

```shell
$ enigma-crypto mlkem keygen --level 768 --public-out kem_pub.pem --private-out kem_priv.pem

# Sender: encapsulate, keeping the encapsulation and shared secret as raw files
$ enigma-crypto mlkem encapsulate --level 768 --public-key kem_pub.pem \
    --encapsulation-out enc.bin --secret-out secretA.bin

# Receiver: recover the same shared secret from the encapsulation
$ enigma-crypto mlkem decapsulate --level 768 --private-key kem_priv.pem --in enc.bin
8dfa813963f7943ce483c6bc5e06bb33eec16317f7537f154215bdc6facecded
```

The hex printed by `decapsulate` matches the sender's `secretA.bin` (`enigma-crypto encode hex --in secretA.bin`).

### cert

X.509 certificates: self-signed generation, CSR, issuance, chain validation, and inspection. Subcommands:
`self-signed`, `csr`, `issue`, `validate`, `inspect`.

Notes:

- `--ca` defaults to **true** on `self-signed` (so a self-signed cert can act as a CA) and **false** on `issue`
  (issued certs are end-entity by default). Pass `--ca false` / `--ca` to flip.
- Certificates are **PEM** by default; use `--format der` for DER, which requires `--out` (binary cannot go to stdout).
- PFX (PKCS#12) export is available on `self-signed` via `--pfx` / `--pfx-password` (+ optional `--pfx-alias`), and
  `inspect` can read a certificate straight from a PFX via `--pfx` / `--pfx-password`.
- `--key-usage` accepts a comma-separated list of: `digitalSignature`, `nonRepudiation`, `keyEncipherment`,
  `dataEncipherment`, `keyAgreement`, `keyCertSign`, `crlSign`, `encipherOnly`, `decipherOnly`. Omit it for a sensible
  default chosen from `--ca`.

#### `cert self-signed`

| Option | Description |
|--------|-------------|
| `-s, --subject <subject>` | **(REQUIRED)** Subject DN, RFC 2253 style (e.g. `"CN=example.com, O=Acme, C=CH"`). |
| `--validity-days <validity-days>` | Validity period in days from now, back-dated one day for clock skew (default 365). `[default: 365]` |
| `--key-size <key-size>` | RSA key size in bits (default 2048, minimum 512). `[default: 2048]` |
| `-a, --algo <sha1\|sha256\|sha384\|sha512>` | Signature algorithm (default sha256). `[default: sha256]` |
| `--ca` | Mark the certificate as a CA (BasicConstraints cA=true). Default true; pass `--ca false` for an end-entity self-signed certificate. |
| `--key-usage <key-usage>` | Comma-separated key-usage flags. Omit for a sensible default based on `--ca`. |
| `--san <san>` | Comma-separated DNS subject alternative names (e.g. `"example.com,www.example.com"`). |
| `-o, --out <out>` | Write the certificate to this file (default: standard output, PEM only). |
| `-f, --format <der\|pem>` | Certificate output encoding: pem (default) or der. DER requires `--out`. `[default: pem]` |
| `--key-out <key-out>` | Write the private key PEM to this file (default: standard output). |
| `--key-password <key-password>` | Password for the generated private-key PEM (AES-256-CBC). Omit for an unencrypted key. |
| `--pfx <pfx>` | Also export the certificate + private key to this PKCS#12 (PFX) file (requires `--pfx-password`). |
| `--pfx-password <pfx-password>` | Password protecting the `--pfx` file. |
| `--pfx-alias <pfx-alias>` | Friendly name for the key entry in the PFX (default `enigma`). `[default: enigma]` |

#### `cert csr`

| Option | Description |
|--------|-------------|
| `-s, --subject <subject>` | **(REQUIRED)** Subject DN, RFC 2253 style. |
| `--key-size <key-size>` | RSA key size in bits (default 2048, minimum 512). `[default: 2048]` |
| `-a, --algo <sha1\|sha256\|sha384\|sha512>` | Signature algorithm (default sha256). `[default: sha256]` |
| `-o, --out <out>` | Write the CSR PEM to this file (default: standard output). |
| `--key-out <key-out>` | Write the private key PEM to this file (default: standard output). |
| `--key-password <key-password>` | Password for the generated private-key PEM (AES-256-CBC). Omit for an unencrypted key. |

#### `cert issue`

Issue (sign) a certificate from a CSR using a CA certificate and its private key.

| Option | Description |
|--------|-------------|
| `--csr <csr>` | **(REQUIRED)** Path to the PEM PKCS#10 CSR to fulfill. |
| `--ca-cert <ca-cert>` | **(REQUIRED)** Path to the issuing CA certificate (PEM or DER) — supplies the issuer name and public key. |
| `--ca-key <ca-key>` | **(REQUIRED)** Path to the CA private key PEM used to sign the issued certificate. |
| `--ca-key-password <ca-key-password>` | Password for the CA private-key PEM (AES-256-CBC). Omit for an unencrypted key. |
| `--validity-days <validity-days>` | Validity period in days from now, back-dated one day for clock skew (default 365). `[default: 365]` |
| `-a, --algo <sha1\|sha256\|sha384\|sha512>` | Signature algorithm (default sha256). `[default: sha256]` |
| `--ca` | Mark the issued certificate as a CA (default false — an end-entity certificate). |
| `--key-usage <key-usage>` | Comma-separated key-usage flags. Omit for a sensible default based on `--ca`. |
| `--san <san>` | Comma-separated DNS subject alternative names. |
| `-o, --out <out>` | Write the certificate to this file (default: standard output, PEM only). |
| `-f, --format <der\|pem>` | Certificate output encoding: pem (default) or der. DER requires `--out`. `[default: pem]` |

#### `cert validate`

Validate a certificate's chain against trusted CA certificate(s). A failure exits 1.

| Option | Description |
|--------|-------------|
| `-c, --cert <cert>` | **(REQUIRED)** Path to the end-entity certificate to validate (PEM or DER). |
| `--ca-cert <ca-cert>` | **(REQUIRED)** Path to a trusted CA certificate (PEM or DER). Repeat for multiple trust anchors. |

#### `cert inspect`

Print a human-readable summary of a certificate (subject, issuer, validity, usage, SANs).

| Option | Description |
|--------|-------------|
| `-i, --in <in>` | Read the certificate from this file (PEM or DER). Omit to read from standard input. |
| `--pfx <pfx>` | Read the certificate from this PKCS#12 (PFX) file instead of `--in`/stdin. |
| `--pfx-password <pfx-password>` | Password unlocking the `--pfx` file (default empty). |

#### End-to-end PKI walkthrough

```shell
# 1. Create a self-signed CA (--ca defaults to true here)
$ enigma-crypto cert self-signed \
    --subject "CN=Enigma Test CA, O=Enigma, C=CH" --out ca.pem --key-out ca.key

# 2. Generate a leaf key pair and a CSR for it
$ enigma-crypto cert csr \
    --subject "CN=leaf.example.com, O=Enigma" --out leaf.csr --key-out leaf.key

# 3. Issue the leaf certificate from the CSR, signed by the CA
$ enigma-crypto cert issue \
    --csr leaf.csr --ca-cert ca.pem --ca-key ca.key --san "leaf.example.com" --out leaf.pem

# 4. Validate the leaf against the CA trust anchor (exit 0 on success)
$ enigma-crypto cert validate --cert leaf.pem --ca-cert ca.pem
Valid. The certificate chains to a trusted CA and is within its validity period.

# 5. Inspect the issued certificate
$ enigma-crypto cert inspect --in leaf.pem
Subject:              CN=leaf.example.com,O=Enigma
Issuer:               CN=Enigma Test CA,O=Enigma,C=CH
Serial number:        55dacb71db3b6721da8a2acd51926853
Version:              v3
Not before (UTC):     2026-07-07 12:14:59Z
Not after (UTC):      2027-07-08 12:14:59Z
Signature algorithm:  SHA-256withRSA
CA certificate:       no
Currently valid:      yes
Key usage:            Digital Signature, Key Encipherment
Subject alt. names:   leaf.example.com
```

(Serial number, dates, and validity in step 5 depend on when the certificate was generated.)

## Publishing a self-contained executable

To produce a single, self-contained native executable that runs without a .NET runtime installed, publish per runtime
identifier (RID):

```shell
dotnet publish src/Enigma.Cryptography.Cli -c Release -r win-x64   --self-contained -p:PublishSingleFile=true
dotnet publish src/Enigma.Cryptography.Cli -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true
dotnet publish src/Enigma.Cryptography.Cli -c Release -r osx-x64   --self-contained -p:PublishSingleFile=true
dotnet publish src/Enigma.Cryptography.Cli -c Release -r osx-arm64 --self-contained -p:PublishSingleFile=true
```

The output lands in `bin/Release/net10.0/<RID>/publish/`, and the produced binary is named `enigma-crypto`
(`enigma-crypto.exe` on Windows).

## Security notes

- **Passwords on the command line are not secret.** Values passed to `--password`, `--key-password`,
  `--ca-key-password`, and `--pfx-password` are visible in process listings (`ps`) and your shell history. A
  `--password-stdin` / interactive prompt is a planned future enhancement; until then, prefer reading secrets from
  files or environment where possible, and clear your shell history when appropriate.
- **RSA `encrypt` / `decrypt` is single-block PKCS#1.** It encrypts one RSA block only, so the plaintext must fit
  within a single block for the chosen key size (roughly key-size-in-bytes minus PKCS#1 overhead). For bulk data, use a
  symmetric cipher (`block` / `stream`) and, if needed, wrap the symmetric key with RSA or `mlkem`.
