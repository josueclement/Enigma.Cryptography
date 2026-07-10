using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>encode</c> command group: renders raw input bytes as Base64, Hex, or Base32 text
/// (RFC 4648). One subcommand per codec (<c>encode base64|hex|base32</c>), mirroring the Desktop
/// app's DataEncoding page. Input follows the shared precedence — an <c>--in</c> file (raw bytes),
/// inline <c>--text</c> (UTF-8) or <c>--value</c> (decoded per <c>--in-encoding</c>, which lets one
/// codec transcode into another), or standard input (raw bytes). The encoded string is written to
/// standard output; when <c>--out</c> is given it is written to that file as UTF-8 text (the result
/// of an encode is text, so — unlike the crypto commands — <c>--out</c> here is not raw bytes).
/// </summary>
public static class EncodeCommand
{
    /// <summary>Builds the <c>encode</c> command with one subcommand per codec.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command encode = new("encode", "Encode raw bytes as Base64, Hex, or Base32 text.");
        foreach (string token in OutputEncodingParser.Tokens)
            encode.Subcommands.Add(CreateCodec(token, OutputEncodingParser.Parse(token)));
        return encode;
    }

    private static Command CreateCodec(string token, OutputEncodingType codec)
    {
        Option<string?> inOption = new("--in", "-i")
        {
            Description = "Read raw input bytes from this file. Takes precedence over inline args and stdin."
        };

        Option<string?> textOption = new("--text")
        {
            Description = "Inline input as UTF-8 text (mutually exclusive with --value)."
        };

        Option<string?> valueOption = new("--value")
        {
            Description = "Inline input as an encoded value, decoded with --in-encoding (mutually exclusive with --text)."
        };

        Option<string> inEncodingOption = new("--in-encoding")
        {
            Description = "Encoding of --value: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        inEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write the encoded text to this file (as UTF-8) instead of standard output."
        };

        Command command = new(token, $"Encode raw bytes as {token} text.")
        {
            inOption,
            textOption,
            valueOption,
            inEncodingOption,
            outOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string? inPath = parseResult.GetValue(inOption);
                string? text = parseResult.GetValue(textOption);
                string? value = parseResult.GetValue(valueOption);
                OutputEncodingType inEncoding = OutputEncodingParser.Parse(parseResult.GetValue(inEncodingOption)!);
                string? outPath = parseResult.GetValue(outOption);

                CommandValidation.MutuallyExclusive(("--text", text is not null), ("--value", value is not null));

                byte[]? inline =
                    text is not null ? InputResolver.FromText(text) :
                    value is not null ? InputResolver.FromEncoded(value, inEncoding) :
                    null;

                byte[] input = await InputResolver.ResolveAsync(inPath, inline, ct);

                string encoded = OutputEncodingParser.CreateService(codec).Encode(input);
                await WriteTextAsync(encoded, outPath, ct);
            }, cancellationToken));

        return command;
    }

    // Encoded output is text, so it goes to stdout (with a trailing newline) or to an --out file as
    // UTF-8, rather than through the raw-bytes OutputWriter used by the binary-result commands.
    private static async Task WriteTextAsync(string text, string? outPath, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(outPath) && outPath != "-")
        {
            try
            {
                await File.WriteAllTextAsync(outPath!, text, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot write output file '{outPath}': {ex.Message}");
            }

            return;
        }

        Console.Out.WriteLine(text);
    }
}
