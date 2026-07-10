using System;
using System.CommandLine;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The input/output options shared by the KDF subcommands (<c>kdf pbkdf2</c> and <c>kdf argon2</c>):
/// the <c>--password</c> to derive from, the <c>--salt</c> (supplied encoded per <c>--salt-encoding</c>),
/// the derived-key length in bytes (<c>--size</c>), and where the key goes — raw bytes to an
/// <c>--out</c> file, or encoded text on stdout (<c>--encoding</c>, restricted to hex/Base64 as the
/// plan's key convention). Grouping them here keeps the two subcommands' plumbing identical; each
/// subcommand adds only its function-specific cost parameters. Reuses the PHASE01 shared I/O layer
/// (<see cref="InputResolver"/>, <see cref="OutputWriter"/>).
/// </summary>
/// <remarks>
/// Unlike the cipher/digest commands, a KDF has no streamed data payload: its inputs are the password,
/// salt, and cost parameters, and its output is the derived key. Derivation is CPU-bound (memory-hard
/// for Argon2), so it runs on a background thread; cancellation is best-effort (honoured up to the point
/// the synchronous library call starts — the underlying BouncyCastle generators are not interruptible).
/// </remarks>
internal sealed class KdfIo
{
    /// <summary>The stdout encodings offered for a derived key — hex (default) or Base64, never raw base32.</summary>
    public static readonly string[] EncodingTokens = ["hex", "base64"];

    /// <summary>
    /// A key-derivation operation: derives a <paramref name="size"/>-byte key from
    /// <paramref name="password"/> and <paramref name="salt"/> using the subcommand's cost parameters.
    /// </summary>
    public delegate byte[] KdfOperation(string password, byte[] salt, int size);

    /// <summary><c>--password</c>: the password to derive the key from (UTF-8).</summary>
    public Option<string> PasswordOption { get; }

    /// <summary><c>--salt</c>: the salt, encoded per <see cref="SaltEncodingOption"/>.</summary>
    public Option<string> SaltOption { get; }

    /// <summary><c>--salt-encoding</c>: the encoding <see cref="SaltOption"/> is expressed in.</summary>
    public Option<string> SaltEncodingOption { get; }

    /// <summary><c>--size</c>: the derived-key length in bytes (default 32).</summary>
    public Option<int> SizeOption { get; }

    /// <summary><c>--out</c>: write the raw derived key to a file instead of encoded text on stdout.</summary>
    public Option<string?> OutOption { get; }

    /// <summary><c>--encoding</c>: the encoding used when writing the key to stdout (hex/base64).</summary>
    public Option<string> EncodingOption { get; }

    /// <summary>Builds a fresh set of KDF I/O options (one instance per subcommand).</summary>
    public KdfIo()
    {
        PasswordOption = new("--password", "-p")
        {
            Description = "Password to derive the key from (UTF-8). Visible in process args/history.",
            Required = true
        };

        SaltOption = new("--salt")
        {
            Description = "Salt, encoded per --salt-encoding.",
            Required = true
        };

        SaltEncodingOption = new("--salt-encoding")
        {
            Description = "Encoding of --salt: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        SaltEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        SizeOption = new("--size", "-s")
        {
            Description = "Derived-key length in bytes (default 32).",
            DefaultValueFactory = _ => 32
        };

        OutOption = new("--out", "-o")
        {
            Description = "Write the raw derived key to this file instead of encoded text on stdout."
        };

        EncodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex or base64 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        EncodingOption.AcceptOnlyFromAmong(EncodingTokens);
    }

    /// <summary>Adds every KDF I/O option to <paramref name="command"/>.</summary>
    /// <param name="command">The subcommand to receive the options.</param>
    public void AddTo(Command command)
    {
        command.Options.Add(PasswordOption);
        command.Options.Add(SaltOption);
        command.Options.Add(SaltEncodingOption);
        command.Options.Add(SizeOption);
        command.Options.Add(OutOption);
        command.Options.Add(EncodingOption);
    }

    /// <summary>
    /// Resolves the password, salt, and size, runs <paramref name="operation"/> on a background thread,
    /// and writes the derived key to the configured output sink.
    /// </summary>
    /// <param name="parseResult">The parsed command line, read for the I/O option values.</param>
    /// <param name="operation">The key-derivation function to apply.</param>
    /// <param name="cancellationToken">Cancels the derivation (best-effort) and the write.</param>
    public async Task RunAsync(
        ParseResult parseResult,
        KdfOperation operation,
        CancellationToken cancellationToken)
    {
        string password = parseResult.GetValue(PasswordOption)!;
        OutputEncodingType saltEncoding = OutputEncodingParser.Parse(parseResult.GetValue(SaltEncodingOption)!);
        byte[] salt = InputResolver.FromEncoded(parseResult.GetValue(SaltOption)!, saltEncoding);
        int size = parseResult.GetValue(SizeOption);
        string? outPath = parseResult.GetValue(OutOption);
        OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(EncodingOption)!);

        if (string.IsNullOrEmpty(password))
            throw new UsageException("--password must not be empty.");
        if (salt.Length == 0)
            throw new UsageException("--salt must not be empty.");
        if (size <= 0)
            throw new UsageException("--size must be greater than zero.");

        byte[] key = await Task.Run(() => operation(password, salt, size), cancellationToken);
        await OutputWriter.WriteAsync(key, outPath, outEncoding, cancellationToken);
    }
}
