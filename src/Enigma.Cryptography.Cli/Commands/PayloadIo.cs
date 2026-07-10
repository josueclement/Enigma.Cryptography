using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The payload input/output options shared by the symmetric cipher subcommands
/// (<c>block</c>/<c>stream</c> × <c>encrypt</c>/<c>decrypt</c>): where the data comes from — an
/// <c>--in</c> file, inline <c>--text</c>/<c>--value</c>, or standard input — and where the result
/// goes — raw bytes to an <c>--out</c> file, or encoded text on stdout — plus an optional
/// <c>--progress</c> reporter. Grouping them here keeps the four subcommands' data plumbing
/// identical and reuses the PHASE01 shared I/O layer (<see cref="InputResolver"/>,
/// <see cref="OutputWriter"/>, <see cref="StderrProgressReporter"/>).
/// </summary>
/// <remarks>
/// Input is buffered fully into memory before the cipher runs, matching the byte[]-based shared I/O
/// layer; the library operates over the buffered streams. Large-file true streaming is a possible
/// future enhancement (see the FEATURE-003 completion notes).
/// </remarks>
internal sealed class PayloadIo
{
    /// <summary>
    /// A cipher operation over streams: reads plaintext/ciphertext from <paramref name="input"/>,
    /// writes the transformed bytes to <paramref name="output"/>, optionally reporting per-chunk
    /// byte deltas through <paramref name="progress"/> and honouring <paramref name="cancellationToken"/>.
    /// </summary>
    public delegate Task CipherOperation(
        Stream input,
        Stream output,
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

    /// <summary><c>--out</c>: write raw output bytes to a file instead of encoded text on stdout.</summary>
    public Option<string?> OutOption { get; }

    /// <summary><c>--encoding</c>: the encoding used when writing the result to stdout.</summary>
    public Option<string> EncodingOption { get; }

    /// <summary><c>--progress</c>: report progress to standard error while processing.</summary>
    public Option<bool> ProgressOption { get; }

    /// <summary>Builds a fresh set of payload options (one instance per subcommand).</summary>
    public PayloadIo()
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
            Description = "Write raw output bytes to this file instead of encoded text on stdout."
        };

        EncodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        EncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        ProgressOption = new("--progress")
        {
            Description = "Report progress to standard error while processing."
        };
    }

    /// <summary>Adds every payload option to <paramref name="command"/>.</summary>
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
    /// buffered streams, and writes the result to the configured output sink.
    /// </summary>
    /// <param name="parseResult">The parsed command line, read for the payload option values.</param>
    /// <param name="operation">The cipher transform to apply.</param>
    /// <param name="cancellationToken">Cancels the read, the transform, and the write.</param>
    public async Task RunAsync(
        ParseResult parseResult,
        CipherOperation operation,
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
        using MemoryStream outputStream = new();

        StderrProgressReporter? reporter = showProgress ? new StderrProgressReporter(input.Length) : null;
        await operation(inputStream, outputStream, reporter, cancellationToken);
        reporter?.Complete();

        await OutputWriter.WriteAsync(outputStream.ToArray(), outPath, outEncoding, cancellationToken);
    }
}
