using System.CommandLine;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.StreamCiphers;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>stream</c> subcommand group: stream cipher <c>encrypt</c>/<c>decrypt</c> over the library's
/// ChaCha20 (RFC 7539), original ChaCha20, and Salsa20 engines. Key and nonce are supplied encoded
/// (<c>--key-encoding</c>, default hex); the data payload flows through the shared
/// <see cref="PayloadIo"/> plumbing. The library factory is constructed directly here (no DI — see
/// the FEATURE-003 plan).
/// </summary>
public static class StreamCipherCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IStreamCipherServiceFactory ServiceFactory = new StreamCipherServiceFactory();

    private static readonly string[] Algorithms = ["chacha20-rfc7539", "chacha20", "salsa20"];

    /// <summary>Builds the <c>stream</c> command with its <c>encrypt</c>/<c>decrypt</c> subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command stream = new(
            "stream",
            "Stream cipher encryption/decryption (ChaCha20 RFC 7539, ChaCha20, Salsa20).");
        stream.Subcommands.Add(CreateOperation("encrypt", encrypt: true));
        stream.Subcommands.Add(CreateOperation("decrypt", encrypt: false));
        return stream;
    }

    private static Command CreateOperation(string name, bool encrypt)
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "Cipher algorithm: chacha20-rfc7539, chacha20, or salsa20.",
            Required = true
        };
        algoOption.AcceptOnlyFromAmong(Algorithms);

        Option<string> keyOption = new("--key", "-k")
        {
            Description = "Secret key, encoded per --key-encoding.",
            Required = true
        };

        Option<string> nonceOption = new("--nonce", "-n")
        {
            Description = "Nonce, encoded per --key-encoding.",
            Required = true
        };

        Option<string> keyEncodingOption = new("--key-encoding")
        {
            Description = "Encoding of --key and --nonce: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        keyEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        PayloadIo payload = new();

        Command command = new(
            name,
            encrypt ? "Encrypt data with a stream cipher." : "Decrypt data with a stream cipher.")
        {
            algoOption,
            keyOption,
            nonceOption,
            keyEncodingOption
        };
        payload.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string algo = parseResult.GetValue(algoOption)!;
                OutputEncodingType keyEncoding = OutputEncodingParser.Parse(parseResult.GetValue(keyEncodingOption)!);
                byte[] key = InputResolver.FromEncoded(parseResult.GetValue(keyOption)!, keyEncoding);
                byte[] nonce = InputResolver.FromEncoded(parseResult.GetValue(nonceOption)!, keyEncoding);

                IStreamCipherService service = ServiceFor(algo);

                PayloadIo.CipherOperation operation = encrypt
                    ? (i, o, p, c) => service.EncryptAsync(i, o, key, nonce, p, c)
                    : (i, o, p, c) => service.DecryptAsync(i, o, key, nonce, p, c);

                await payload.RunAsync(parseResult, operation, ct);
            }, cancellationToken));

        return command;
    }

    private static IStreamCipherService ServiceFor(string algo) => algo switch
    {
        "chacha20-rfc7539" => ServiceFactory.CreateChaCha7539Service(),
        "chacha20" => ServiceFactory.CreateChaCha20Service(),
        "salsa20" => ServiceFactory.CreateSalsa20Service(),
        _ => throw new UsageException($"Unknown algorithm '{algo}'.")
    };
}
