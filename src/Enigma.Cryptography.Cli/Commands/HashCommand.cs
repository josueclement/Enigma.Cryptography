using System.CommandLine;
using System.Globalization;
using Enigma.Cryptography.Hash;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>hash</c> subcommand: computes a cryptographic digest (MD5, SHA-1, SHA-256, SHA-512, or SHA-3)
/// over data supplied via file, inline argument, or stdin, emitting the digest as hex/Base64 text or raw
/// bytes to a file. SHA-3's output size is chosen with <c>--bits</c> (224/256/384/512, default 512),
/// ignored for the other algorithms. The library factory is constructed directly here (no DI — see the
/// FEATURE-003 plan), mirroring the Desktop app's per-module option decisions.
/// </summary>
public static class HashCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IHashServiceFactory ServiceFactory = new HashServiceFactory();

    private static readonly string[] Algorithms = ["md5", "sha1", "sha256", "sha512", "sha3"];

    private static readonly string[] Sha3BitLengths = ["224", "256", "384", "512"];

    /// <summary>Builds the <c>hash</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "Digest algorithm: md5, sha1, sha256, sha512, or sha3.",
            Required = true
        };
        algoOption.AcceptOnlyFromAmong(Algorithms);

        Option<string> bitsOption = new("--bits")
        {
            Description = "SHA-3 output size in bits: 224, 256, 384, or 512 (default 512). Ignored for other algorithms.",
            DefaultValueFactory = _ => "512"
        };
        bitsOption.AcceptOnlyFromAmong(Sha3BitLengths);

        DigestIo digestIo = new();

        Command command = new("hash", "Compute a cryptographic digest (MD5, SHA-1, SHA-256, SHA-512, SHA-3).")
        {
            algoOption,
            bitsOption
        };
        digestIo.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string algo = parseResult.GetValue(algoOption)!;
                int bits = int.Parse(parseResult.GetValue(bitsOption)!, CultureInfo.InvariantCulture);

                IHashService service = ServiceFor(algo, bits);
                await digestIo.RunAsync(parseResult, (i, p, c) => service.HashAsync(i, p, c), ct);
            }, cancellationToken));

        return command;
    }

    private static IHashService ServiceFor(string algo, int sha3Bits) => algo switch
    {
        "md5" => ServiceFactory.CreateMd5Service(),
        "sha1" => ServiceFactory.CreateSha1Service(),
        "sha256" => ServiceFactory.CreateSha256Service(),
        "sha512" => ServiceFactory.CreateSha512Service(),
        "sha3" => ServiceFactory.CreateSha3Service(sha3Bits),
        _ => throw new UsageException($"Unknown algorithm '{algo}'.")
    };
}
