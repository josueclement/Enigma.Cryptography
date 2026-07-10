using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The input/output options shared by the digest subcommands (<c>hash</c> and <c>hmac</c>): where the
/// data comes from — an <c>--in</c> file, inline <c>--text</c>/<c>--value</c>, or standard input — and
/// where the computed digest goes — raw bytes to an <c>--out</c> file, or encoded text on stdout — plus
/// an optional <c>--progress</c> reporter. It mirrors <see cref="PayloadIo"/> but for one-way digest
/// operations that <em>return</em> bytes rather than transforming a stream, and it restricts the stdout
/// encoding to hex/Base64 (the plan's digest convention), reusing the PHASE01 shared I/O layer
/// (<see cref="InputResolver"/>, <see cref="OutputWriter"/>, <see cref="StderrProgressReporter"/>).
/// </summary>
/// <remarks>
/// Input is buffered fully into memory before the digest runs, matching the byte[]-based shared I/O
/// layer; the library operates over the buffered stream. Large-file true streaming is a possible future
/// enhancement (see the FEATURE-003 completion notes).
/// </remarks>
internal sealed class DigestIo
{
    /// <summary>The stdout encodings offered for a digest — hex (default) or Base64, never raw base32.</summary>
    public static readonly string[] EncodingTokens = ["hex", "base64"];

    /// <summary>
    /// A digest operation over a stream: reads the data from <paramref name="input"/> and returns the
    /// computed digest/MAC, optionally reporting per-chunk byte deltas through <paramref name="progress"/>
    /// and honouring <paramref name="cancellationToken"/>.
    /// </summary>
    public delegate Task<byte[]> DigestOperation(
        Stream input,
        IProgress<int>? progress,
        CancellationToken cancellationToken);

    /// <summary><c>--in</c>: read input bytes from a file (highest input precedence).</summary>
    public Option<string?> InOption { get; }

    /// <summary><c>--text</c>: inline input interpreted as UTF-8 text.</summary>
    public Option<string?> TextOption { get; }

    /// <summary><c>--value</c>: inline input interpreted as an encoded value (see <see cref="InEncodingOption"/>).</summary>
    public Option<string?> ValueOption { get; }

    /// <summary><c>--in-encoding</c>: the encoding <see cref="ValueOption"/> is expressed in.</summary>
    public Option<string> InEncodingOption { get; }

    /// <summary><c>--out</c>: write the raw digest bytes to a file instead of encoded text on stdout.</summary>
    public Option<string?> OutOption { get; }

    /// <summary><c>--encoding</c>: the encoding used when writing the digest to stdout (hex/base64).</summary>
    public Option<string> EncodingOption { get; }

    /// <summary><c>--progress</c>: report progress to standard error while processing.</summary>
    public Option<bool> ProgressOption { get; }

    /// <summary>Builds a fresh set of digest I/O options (one instance per subcommand).</summary>
    public DigestIo()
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
            Description = "Write the raw digest bytes to this file instead of encoded text on stdout."
        };

        EncodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex or base64 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        EncodingOption.AcceptOnlyFromAmong(EncodingTokens);

        ProgressOption = new("--progress")
        {
            Description = "Report progress to standard error while processing."
        };
    }

    /// <summary>Adds every digest I/O option to <paramref name="command"/>.</summary>
    /// <param name="command">The subcommand to receive the options.</param>
    public void AddTo(Command command)
    {
        command.Options.Add(InOption);
        command.Options.Add(TextOption);
        command.Options.Add(ValueOption);
        command.Options.Add(InEncodingOption);
        command.Options.Add(OutOption);
        command.Options.Add(EncodingOption);
        command.Options.Add(ProgressOption);
    }

    /// <summary>
    /// Resolves the input bytes (file / inline / stdin), runs <paramref name="operation"/> over the
    /// buffered stream, and writes the resulting digest to the configured output sink.
    /// </summary>
    /// <param name="parseResult">The parsed command line, read for the I/O option values.</param>
    /// <param name="operation">The digest computation to apply.</param>
    /// <param name="cancellationToken">Cancels the read, the computation, and the write.</param>
    public async Task RunAsync(
        ParseResult parseResult,
        DigestOperation operation,
        CancellationToken cancellationToken)
    {
        string? inPath = parseResult.GetValue(InOption);
        string? text = parseResult.GetValue(TextOption);
        string? value = parseResult.GetValue(ValueOption);
        OutputEncodingType inEncoding = OutputEncodingParser.Parse(parseResult.GetValue(InEncodingOption)!);
        string? outPath = parseResult.GetValue(OutOption);
        OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(EncodingOption)!);
        bool showProgress = parseResult.GetValue(ProgressOption);

        CommandValidation.MutuallyExclusive(("--text", text is not null), ("--value", value is not null));

        byte[]? inline =
            text is not null ? InputResolver.FromText(text) :
            value is not null ? InputResolver.FromEncoded(value, inEncoding) :
            null;

        byte[] input = await InputResolver.ResolveAsync(inPath, inline, cancellationToken);

        using MemoryStream inputStream = new(input, writable: false);

        StderrProgressReporter? reporter = showProgress ? new StderrProgressReporter(input.Length) : null;
        byte[] digest = await operation(inputStream, reporter, cancellationToken);
        reporter?.Complete();

        await OutputWriter.WriteAsync(digest, outPath, outEncoding, cancellationToken);
    }
}
