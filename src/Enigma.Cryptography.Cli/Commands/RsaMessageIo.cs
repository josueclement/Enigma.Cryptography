using System;
using System.CommandLine;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The message input/output options shared by the byte-in/byte-out RSA subcommands
/// (<c>rsa encrypt</c>/<c>decrypt</c>/<c>sign</c>): where the data comes from — an <c>--in</c> file,
/// inline <c>--text</c>/<c>--value</c>, or standard input — and where the single-block result goes —
/// raw bytes to an <c>--out</c> file, or hex/Base64 text on stdout. Unlike <see cref="PayloadIo"/>
/// (streamed ciphers) and <see cref="DigestIo"/> (streamed digests), RSA is a single small block, so
/// the transform is a synchronous <c>byte[] -&gt; byte[]</c> with no progress reporting. Output is
/// restricted to hex/Base64 (the plan's binary-payload convention). The input options can be added on
/// their own (<see cref="AddInputTo"/>) for <c>rsa verify</c>, which reads a message but produces no
/// byte output. Reuses the PHASE01 shared I/O layer (<see cref="InputResolver"/>,
/// <see cref="OutputWriter"/>).
/// </summary>
internal sealed class RsaMessageIo
{
    /// <summary>The stdout encodings offered for an RSA result — hex (default) or Base64, never base32.</summary>
    public static readonly string[] EncodingTokens = ["hex", "base64"];

    /// <summary><c>--in</c>: read input bytes from a file (highest input precedence).</summary>
    public Option<string?> InOption { get; }

    /// <summary><c>--text</c>: inline input interpreted as UTF-8 text.</summary>
    public Option<string?> TextOption { get; }

    /// <summary><c>--value</c>: inline input interpreted as an encoded value (see <see cref="InEncodingOption"/>).</summary>
    public Option<string?> ValueOption { get; }

    /// <summary><c>--in-encoding</c>: the encoding <see cref="ValueOption"/> is expressed in.</summary>
    public Option<string> InEncodingOption { get; }

    /// <summary><c>--out</c>: write the raw result bytes to a file instead of encoded text on stdout.</summary>
    public Option<string?> OutOption { get; }

    /// <summary><c>--encoding</c>: the encoding used when writing the result to stdout (hex/base64).</summary>
    public Option<string> EncodingOption { get; }

    /// <summary>Builds a fresh set of message I/O options (one instance per subcommand).</summary>
    public RsaMessageIo()
    {
        InOption = new("--in", "-i")
        {
            Description = "Read input bytes from this file. Takes precedence over inline args and stdin."
        };

        TextOption = new("--text")
        {
            Description = "Inline input as UTF-8 text (mutually exclusive with --value)."
        };

        ValueOption = new("--value")
        {
            Description = "Inline input as an encoded value, decoded with --in-encoding (mutually exclusive with --text)."
        };

        InEncodingOption = new("--in-encoding")
        {
            Description = "Encoding of --value: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        InEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        OutOption = new("--out", "-o")
        {
            Description = "Write the raw result bytes to this file instead of encoded text on stdout."
        };

        EncodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex or base64 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        EncodingOption.AcceptOnlyFromAmong(EncodingTokens);
    }

    /// <summary>Adds the input options only (for subcommands that read a message but emit no bytes).</summary>
    /// <param name="command">The subcommand to receive the input options.</param>
    public void AddInputTo(Command command)
    {
        command.Options.Add(InOption);
        command.Options.Add(TextOption);
        command.Options.Add(ValueOption);
        command.Options.Add(InEncodingOption);
    }

    /// <summary>Adds every message I/O option (input and output) to <paramref name="command"/>.</summary>
    /// <param name="command">The subcommand to receive the options.</param>
    public void AddTo(Command command)
    {
        AddInputTo(command);
        command.Options.Add(OutOption);
        command.Options.Add(EncodingOption);
    }

    /// <summary>
    /// Resolves the input bytes from the file / inline / stdin sources, in precedence order.
    /// </summary>
    /// <param name="parseResult">The parsed command line, read for the input option values.</param>
    /// <param name="cancellationToken">Cancels a slow file/stdin read.</param>
    /// <returns>The resolved input bytes.</returns>
    public async Task<byte[]> ResolveInputAsync(ParseResult parseResult, CancellationToken cancellationToken)
    {
        string? inPath = parseResult.GetValue(InOption);
        string? text = parseResult.GetValue(TextOption);
        string? value = parseResult.GetValue(ValueOption);
        OutputEncodingType inEncoding = OutputEncodingParser.Parse(parseResult.GetValue(InEncodingOption)!);

        CommandValidation.MutuallyExclusive(("--text", text is not null), ("--value", value is not null));

        byte[]? inline =
            text is not null ? InputResolver.FromText(text) :
            value is not null ? InputResolver.FromEncoded(value, inEncoding) :
            null;

        return await InputResolver.ResolveAsync(inPath, inline, cancellationToken);
    }

    /// <summary>
    /// Resolves the input bytes, applies <paramref name="transform"/> (the RSA operation), and writes
    /// the result to the configured output sink (raw file or encoded stdout).
    /// </summary>
    /// <param name="parseResult">The parsed command line, read for the I/O option values.</param>
    /// <param name="transform">The single-block RSA transform to apply.</param>
    /// <param name="cancellationToken">Cancels the read and the write.</param>
    public async Task RunAsync(
        ParseResult parseResult,
        Func<byte[], byte[]> transform,
        CancellationToken cancellationToken)
    {
        string? outPath = parseResult.GetValue(OutOption);
        OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(EncodingOption)!);

        byte[] input = await ResolveInputAsync(parseResult, cancellationToken);
        byte[] output = transform(input);

        await OutputWriter.WriteAsync(output, outPath, outEncoding, cancellationToken);
    }
}
