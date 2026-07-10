using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.PQC;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>mlkem</c> command group: post-quantum ML-KEM (module-lattice key encapsulation) key generation,
/// encapsulation, and decapsulation over the library's PQC module. <c>mlkem keygen</c> writes a PEM key
/// pair (the private key optionally encrypted with <c>--key-password</c>, AES-256-CBC);
/// <c>mlkem encapsulate</c> produces an encapsulation (transmit to the private-key holder) and the matching
/// shared secret from a public key; <c>mlkem decapsulate</c> recovers the shared secret from an
/// encapsulation using the private key. Every subcommand takes a <c>--level</c> (512 / 768 / 1024) because
/// the library builds a service per security level — the level used to encapsulate or decapsulate must
/// match the one used to generate the key. Keys flow through <see cref="PqcKeyIo"/>; the decapsulation
/// input/output uses the shared <see cref="PqcMessageIo"/> plumbing. The library factory is constructed
/// directly here (no DI — see the FEATURE-003 plan), mirroring the Desktop app's PQC page decisions.
/// </summary>
public static class MlKemCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IMLKemServiceFactory ServiceFactory = new MLKemServiceFactory();

    private static readonly string[] Levels = ["512", "768", "1024"];

    /// <summary>Builds the <c>mlkem</c> command with its three subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command mlkem = new(
            "mlkem",
            "ML-KEM (post-quantum module-lattice key encapsulation) keygen, encapsulate, and decapsulate.");
        mlkem.Subcommands.Add(CreateKeygen());
        mlkem.Subcommands.Add(CreateEncapsulate());
        mlkem.Subcommands.Add(CreateDecapsulate());
        return mlkem;
    }

    private static Command CreateKeygen()
    {
        Option<string> levelOption = LevelOption();
        Option<string?> publicOutOption = PqcKeyIo.PublicOutOption();
        Option<string?> privateOutOption = PqcKeyIo.PrivateOutOption();
        Option<string?> keyPasswordOption = PqcKeyIo.SaveKeyPasswordOption();

        Command command = new("keygen", "Generate an ML-KEM key pair and write the keys as PEM.")
        {
            levelOption,
            publicOutOption,
            privateOutOption,
            keyPasswordOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                IMLKemService service = CreateService(parseResult.GetValue(levelOption)!);
                AsymmetricCipherKeyPair keyPair = service.GenerateKeyPair();

                PqcKeyIo.WriteKeyPair(
                    keyPair,
                    parseResult.GetValue(publicOutOption),
                    parseResult.GetValue(privateOutOption),
                    parseResult.GetValue(keyPasswordOption));

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateEncapsulate()
    {
        Option<string> levelOption = LevelOption();
        Option<string> publicKeyOption = PqcKeyIo.PublicKeyOption();
        Option<string?> encapsulationOutOption = new("--encapsulation-out")
        {
            Description = "Write the raw encapsulation bytes to this file (default: encoded on stdout)."
        };
        Option<string?> secretOutOption = new("--secret-out")
        {
            Description = "Write the raw shared-secret bytes to this file (default: encoded on stdout)."
        };
        Option<string> encodingOption = EncodingOption();

        Command command = new(
            "encapsulate", "Encapsulate a shared secret with an ML-KEM public key.")
        {
            levelOption,
            publicKeyOption,
            encapsulationOutOption,
            secretOutOption,
            encodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter publicKey = PqcKeyIo.LoadPublicKey(parseResult.GetValue(publicKeyOption)!);
                OutputEncodingType encoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);

                IMLKemService service = CreateService(parseResult.GetValue(levelOption)!);
                (byte[] encapsulation, byte[] secret) = service.Encapsulate(publicKey);

                await WriteValueAsync(
                    "encapsulation", encapsulation, parseResult.GetValue(encapsulationOutOption), encoding, ct);
                await WriteValueAsync(
                    "secret", secret, parseResult.GetValue(secretOutOption), encoding, ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateDecapsulate()
    {
        Option<string> levelOption = LevelOption();
        Option<string> privateKeyOption = PqcKeyIo.PrivateKeyOption();
        Option<string?> keyPasswordOption = PqcKeyIo.KeyPasswordOption();
        PqcMessageIo io = new();

        Command command = new(
            "decapsulate", "Recover the shared secret from an encapsulation with an ML-KEM private key.")
        {
            levelOption,
            privateKeyOption,
            keyPasswordOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter privateKey = PqcKeyIo.LoadPrivateKey(
                    parseResult.GetValue(privateKeyOption)!, parseResult.GetValue(keyPasswordOption));
                IMLKemService service = CreateService(parseResult.GetValue(levelOption)!);
                await io.RunAsync(parseResult, encapsulation => service.Decapsulate(encapsulation, privateKey), ct);
            }, cancellationToken));

        return command;
    }

    // --- Helpers ---

    private static Option<string> LevelOption()
    {
        Option<string> levelOption = new("--level", "-l")
        {
            Description = "ML-KEM security level: 512, 768, or 1024 (default 768). Must match the key's level.",
            DefaultValueFactory = _ => "768"
        };
        levelOption.AcceptOnlyFromAmong(Levels);
        return levelOption;
    }

    private static Option<string> EncodingOption()
    {
        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout values: hex or base64 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        encodingOption.AcceptOnlyFromAmong(PqcMessageIo.EncodingTokens);
        return encodingOption;
    }

    private static IMLKemService CreateService(string level) => level switch
    {
        "512" => ServiceFactory.CreateKem512Service(),
        "768" => ServiceFactory.CreateKem768Service(),
        "1024" => ServiceFactory.CreateKem1024Service(),
        _ => throw new UsageException($"Unknown ML-KEM level '{level}'. Expected 512, 768, or 1024.")
    };

    /// <summary>
    /// Writes one of the encapsulate outputs: raw bytes to <paramref name="outPath"/> when a file is
    /// given, otherwise a labelled <c>&lt;label&gt;: &lt;encoded&gt;</c> line on standard output so the
    /// two values remain distinguishable.
    /// </summary>
    private static async Task WriteValueAsync(
        string label, byte[] data, string? outPath, OutputEncodingType encoding, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(outPath) && outPath != "-")
        {
            try
            {
                await File.WriteAllBytesAsync(outPath!, data, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot write {label} file '{outPath}': {ex.Message}");
            }

            return;
        }

        string encoded = OutputEncodingParser.CreateService(encoding).Encode(data);
        Console.Out.WriteLine($"{label}: {encoded}");
    }
}
