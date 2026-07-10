using System.CommandLine;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.Hmac;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>hmac</c> subcommand: computes a keyed-hash message authentication code (HMAC-SHA1,
/// HMAC-SHA256, or HMAC-SHA512) over data supplied via file, inline argument, or stdin, emitting the
/// code as hex/Base64 text or raw bytes to a file. The key is supplied encoded (<c>--key-encoding</c>,
/// default hex). The library factory is constructed directly here (no DI — see the FEATURE-003 plan),
/// mirroring the Desktop app's per-module option decisions.
/// </summary>
public static class HmacCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IHmacServiceFactory ServiceFactory = new HmacServiceFactory();

    private static readonly string[] Algorithms = ["sha1", "sha256", "sha512"];

    /// <summary>Builds the <c>hmac</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "HMAC digest algorithm: sha1, sha256, or sha512.",
            Required = true
        };
        algoOption.AcceptOnlyFromAmong(Algorithms);

        Option<string> keyOption = new("--key", "-k")
        {
            Description = "Secret key, encoded per --key-encoding.",
            Required = true
        };

        Option<string> keyEncodingOption = new("--key-encoding")
        {
            Description = "Encoding of --key: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        keyEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        DigestIo digestIo = new();

        Command command = new("hmac", "Compute a keyed-hash MAC (HMAC-SHA1, HMAC-SHA256, HMAC-SHA512).")
        {
            algoOption,
            keyOption,
            keyEncodingOption
        };
        digestIo.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string algo = parseResult.GetValue(algoOption)!;
                OutputEncodingType keyEncoding = OutputEncodingParser.Parse(parseResult.GetValue(keyEncodingOption)!);
                byte[] key = InputResolver.FromEncoded(parseResult.GetValue(keyOption)!, keyEncoding);

                if (key.Length == 0)
                    throw new UsageException("--key must not be empty.");

                IHmacService service = ServiceFor(algo, key);
                await digestIo.RunAsync(parseResult, (i, p, c) => service.ComputeHmacAsync(i, p, c), ct);
            }, cancellationToken));

        return command;
    }

    private static IHmacService ServiceFor(string algo, byte[] key) => algo switch
    {
        "sha1" => ServiceFactory.CreateHmacSha1Service(key),
        "sha256" => ServiceFactory.CreateHmacSha256Service(key),
        "sha512" => ServiceFactory.CreateHmacSha512Service(key),
        _ => throw new UsageException($"Unknown algorithm '{algo}'.")
    };
}
