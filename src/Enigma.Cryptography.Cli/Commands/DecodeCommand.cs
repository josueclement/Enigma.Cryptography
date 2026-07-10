using System.CommandLine;
using System.Text;
using Enigma.Cryptography.Cli.Io;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>decode</c> command group: parses Base64, Hex, or Base32 text (RFC 4648) back to raw
/// bytes. One subcommand per codec (<c>decode base64|hex|base32</c>), mirroring the Desktop app's
/// DataEncoding page. The encoded text comes from an <c>--in</c> file, an inline <c>--value</c>, or
/// standard input (surrounding whitespace/newlines are trimmed). The decoded bytes are written raw
/// to an <c>--out</c> file; with no file they are re-encoded for safe display on stdout via
/// <c>--encoding</c> (default hex), honouring the CLI's "no raw bytes on stdout" contract.
/// </summary>
public static class DecodeCommand
{
    /// <summary>Builds the <c>decode</c> command with one subcommand per codec.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command decode = new("decode", "Decode Base64, Hex, or Base32 text back to raw bytes.");
        foreach (string token in OutputEncodingParser.Tokens)
            decode.Subcommands.Add(CreateCodec(token, OutputEncodingParser.Parse(token)));
        return decode;
    }

    private static Command CreateCodec(string token, OutputEncodingType codec)
    {
        Option<string?> inOption = new("--in", "-i")
        {
            Description = "Read the encoded text from this file. Takes precedence over --value and stdin."
        };

        Option<string?> valueOption = new("--value")
        {
            Description = "Inline encoded text to decode."
        };

        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write the decoded raw bytes to this file instead of re-encoded text on stdout."
        };

        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Encoding used to render decoded bytes on stdout: hex, base64, or base32 (default hex). Raw bytes are only written to --out.",
            DefaultValueFactory = _ => "hex"
        };
        encodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Command command = new(token, $"Decode {token} text back to raw bytes.")
        {
            inOption,
            valueOption,
            outOption,
            encodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string? inPath = parseResult.GetValue(inOption);
                string? value = parseResult.GetValue(valueOption);
                string? outPath = parseResult.GetValue(outOption);
                OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);

                // The encoded text is UTF-8: from --in it is the file content, from --value the inline
                // argument, otherwise stdin. Precedence matches the rest of the CLI: file, inline, stdin.
                byte[] rawInput = await InputResolver.ResolveAsync(
                    inPath, value is not null ? InputResolver.FromText(value) : null, ct);
                string encodedText = Encoding.UTF8.GetString(rawInput).Trim();

                if (encodedText.Length == 0)
                    throw new UsageException("No input to decode.");

                byte[] decoded = OutputEncodingParser.CreateService(codec).Decode(encodedText);
                await OutputWriter.WriteAsync(decoded, outPath, outEncoding, ct);
            }, cancellationToken));

        return command;
    }
}
