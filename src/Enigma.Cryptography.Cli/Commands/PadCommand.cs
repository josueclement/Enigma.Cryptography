using System.CommandLine;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.Padding;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>pad</c> and <c>unpad</c> subcommands: apply or remove block padding (None, PKCS7,
/// ISO 7816-4, X9.23) up to a chosen block size. Both are byte-level, small-data operations, so
/// they use the shared byte I/O (raw input via <c>--in</c>/<c>--text</c>/<c>--value</c>/stdin; raw
/// output to <c>--out</c> or encoded text on stdout). ISO 10126 is intentionally omitted: it needs a
/// SecureRandom the standalone <see cref="IPaddingService"/> cannot supply (mirrors the Desktop app).
/// The library factory is constructed directly here (no DI — see the FEATURE-003 plan).
/// </summary>
public static class PadCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IPaddingServiceFactory Factory = new PaddingServiceFactory();

    private static readonly string[] Schemes = ["none", "pkcs7", "iso7816", "x923"];

    /// <summary>Builds the <c>pad</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command CreatePad() => Create("pad", "Apply block padding to data.", unpad: false);

    /// <summary>Builds the <c>unpad</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command CreateUnpad() => Create("unpad", "Remove block padding from data.", unpad: true);

    private static Command Create(string name, string description, bool unpad)
    {
        Option<string> schemeOption = new("--scheme", "-s")
        {
            Description = "Padding scheme: none, pkcs7, iso7816, or x923 (default pkcs7).",
            DefaultValueFactory = _ => "pkcs7"
        };
        schemeOption.AcceptOnlyFromAmong(Schemes);

        Option<int> blockSizeOption = new("--block-size", "-b")
        {
            Description = "Block size in bytes, 1-255 (default 16).",
            DefaultValueFactory = _ => 16
        };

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
            Description = "Write raw output bytes to this file instead of encoded text on stdout."
        };

        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        encodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Command command = new(name, description)
        {
            schemeOption,
            blockSizeOption,
            inOption,
            textOption,
            valueOption,
            inEncodingOption,
            outOption,
            encodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string scheme = parseResult.GetValue(schemeOption)!;
                int blockSize = parseResult.GetValue(blockSizeOption);
                string? inPath = parseResult.GetValue(inOption);
                string? text = parseResult.GetValue(textOption);
                string? value = parseResult.GetValue(valueOption);
                OutputEncodingType inEncoding = OutputEncodingParser.Parse(parseResult.GetValue(inEncodingOption)!);
                string? outPath = parseResult.GetValue(outOption);
                OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);

                if (blockSize is < 1 or > 255)
                    throw new UsageException("--block-size must be between 1 and 255.");

                CommandValidation.MutuallyExclusive(("--text", text is not null), ("--value", value is not null));

                byte[]? inline =
                    text is not null ? InputResolver.FromText(text) :
                    value is not null ? InputResolver.FromEncoded(value, inEncoding) :
                    null;

                byte[] input = await InputResolver.ResolveAsync(inPath, inline, ct);

                IPaddingService service = ServiceFor(scheme);
                byte[] result = unpad ? service.Unpad(input, blockSize) : service.Pad(input, blockSize);

                await OutputWriter.WriteAsync(result, outPath, outEncoding, ct);
            }, cancellationToken));

        return command;
    }

    private static IPaddingService ServiceFor(string scheme) => scheme switch
    {
        "none" => Factory.CreateNoPaddingService(),
        "pkcs7" => Factory.CreatePkcs7Service(),
        "iso7816" => Factory.CreateIso7816Service(),
        "x923" => Factory.CreateX923Service(),
        _ => throw new UsageException($"Unknown padding scheme '{scheme}'.")
    };
}
