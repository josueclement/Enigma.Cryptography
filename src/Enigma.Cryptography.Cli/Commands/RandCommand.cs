using System.CommandLine;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.Utils;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>rand</c> subcommand: generates cryptographically secure random bytes. It doubles as
/// the scaffolding phase's smoke test, exercising the shared output pipeline (encoded stdout or
/// raw <c>--out</c> file) and the error → exit-code mapping. The full utilities group formalises
/// this command in a later phase.
/// </summary>
public static class RandCommand
{
    /// <summary>Builds the <c>rand</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Option<int> sizeOption = new("--size", "-s")
        {
            Description = "Number of random bytes to generate.",
            Required = true
        };

        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        encodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write raw random bytes to this file instead of encoded text on stdout."
        };

        Command command = new("rand", "Generate cryptographically secure random bytes.")
        {
            sizeOption,
            encodingOption,
            outOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                int size = parseResult.GetValue(sizeOption);
                OutputEncodingType encoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);
                string? outPath = parseResult.GetValue(outOption);

                if (size <= 0)
                    throw new UsageException("--size must be greater than zero.");

                byte[] bytes = RandomUtils.GenerateRandomBytes(size);
                await OutputWriter.WriteAsync(bytes, outPath, encoding, ct);
            }, cancellationToken));

        return command;
    }
}
